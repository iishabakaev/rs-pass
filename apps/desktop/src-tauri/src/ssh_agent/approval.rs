//! Per-signature approval as a native dialog; works with the main window hidden.

use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use crate::native_text::{tr, trf};
use rs_pass_ssh_agent::{Approval, ApprovalRequest, Approver, Peer};
use tauri::{AppHandle, Manager};
use tauri_plugin_dialog::{
    DialogExt, MessageDialogButtons, MessageDialogKind, MessageDialogResult,
};

/// "This app" approvals last this long.
const REMEMBER: Duration = Duration::from_mins(10);
/// Unanswered dialog = deny (the dialog stays open; a late answer is ignored).
const ANSWER_TIMEOUT: Duration = Duration::from_secs(60);

fn title() -> &'static str {
    tr("rs-pass: SSH signature", "rs-pass: подпись SSH")
}

/// Button labels in the UI language; the answer is matched against the same strings.
struct Labels {
    once: &'static str,
    for_process: &'static str,
    deny: &'static str,
}

fn labels() -> Labels {
    Labels {
        once: tr("Allow once", "Разрешить один раз"),
        for_process: tr("Allow 10 minutes", "Разрешить на 10 минут"),
        deny: tr("Deny", "Запретить"),
    }
}

/// One dialog at a time.
pub(crate) struct DialogApprover {
    app: AppHandle,
    turn: Mutex<()>,
    active: Arc<AtomicBool>,
}

impl DialogApprover {
    pub(crate) fn new(app: AppHandle, active: Arc<AtomicBool>) -> Self {
        Self {
            app,
            active,
            turn: Mutex::new(()),
        }
    }
}

impl Approver for DialogApprover {
    fn approve(&self, request: &ApprovalRequest) -> Approval {
        let Some(version) = self.policy_version() else {
            return Approval::Deny;
        };
        let session = self.app.state::<crate::state::Session>();
        let generation = session.generation();
        let current =
            || self.policy_version() == Some(version) && session.generation() == generation;
        let Ok(_turn) = self.turn.lock() else {
            return Approval::Deny;
        };
        if !current() {
            return Approval::Deny;
        }
        let required = self
            .app
            .state::<super::AgentRuntime>()
            .policy
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .required;
        let remember = !required && can_remember(request);
        let mut labels = labels();
        if required {
            labels.once = tr("Verify once…", "Подтвердить личность…");
        }
        // Deny sits in the cancel slot: closing the dialog (Esc, window close) reports it.
        let buttons = if remember {
            MessageDialogButtons::YesNoCancelCustom(
                labels.once.into(),
                labels.for_process.into(),
                labels.deny.into(),
            )
        } else {
            MessageDialogButtons::OkCancelCustom(labels.once.into(), labels.deny.into())
        };
        let kind = if request.forwarded {
            MessageDialogKind::Warning
        } else {
            MessageDialogKind::Info
        };
        let (tx, rx) = mpsc::channel();
        self.app
            .dialog()
            .message(message(request))
            .title(title())
            .kind(kind)
            .buttons(buttons)
            .show_with_result(move |result| {
                let _ = tx.send(result);
            });
        let choice = rx
            .recv_timeout(ANSWER_TIMEOUT)
            .map_or(Approval::Deny, |result| answer(&result, &labels, remember));
        if !current() {
            return Approval::Deny;
        }
        let result = verify_choice(required, choice, || {
            let reason = trf(
                "Approve an SSH signature with key {}",
                "Подтвердите SSH-подпись ключом {}",
                &[&request.fingerprint],
            );
            verify(&self.app, &reason)
        });
        if current() { result } else { Approval::Deny }
    }

    fn policy_version(&self) -> Option<u64> {
        self.active.load(Ordering::Acquire).then(|| {
            self.app
                .state::<super::AgentRuntime>()
                .policy
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .version
        })
    }
}

fn verify_choice(required: bool, choice: Approval, verify: impl FnOnce() -> bool) -> Approval {
    if !required {
        return choice;
    }
    if choice == Approval::Once && verify() {
        Approval::Once
    } else {
        Approval::Deny
    }
}

#[cfg(target_os = "macos")]
fn verify(_: &AppHandle, reason: &str) -> bool {
    rs_pass_user_presence::verify(reason, ANSWER_TIMEOUT)
}

#[cfg(windows)]
fn verify(app: &AppHandle, reason: &str) -> bool {
    let Some(window) = app.get_webview_window("main") else {
        return false;
    };
    let (send, receive) = mpsc::channel();
    let reason = reason.to_owned();
    let deadline = std::time::Instant::now() + ANSWER_TIMEOUT;
    if app
        .run_on_main_thread(move || {
            if std::time::Instant::now() >= deadline {
                return;
            }
            if window.show().is_err() || window.set_focus().is_err() {
                return;
            }
            let _ = send.send(rs_pass_user_presence::request(&window, &reason));
        })
        .is_err()
    {
        return false;
    }
    receive
        .recv_timeout(ANSWER_TIMEOUT)
        .ok()
        .flatten()
        .is_some_and(|v| v.wait(deadline.saturating_duration_since(std::time::Instant::now())))
}

#[cfg(not(any(target_os = "macos", windows)))]
fn verify(_: &AppHandle, _: &str) -> bool {
    false
}

/// Same rule as the agent: never for forwarded requests or processes without a start time.
fn can_remember(request: &ApprovalRequest) -> bool {
    !request.forwarded
        && request
            .peer
            .as_ref()
            .is_some_and(|p| p.start_time.is_some())
}

/// Only an exact button label approves; anything else (close, unknown) denies.
fn answer(result: &MessageDialogResult, labels: &Labels, remember: bool) -> Approval {
    match result {
        MessageDialogResult::Custom(label) if label == labels.once => Approval::Once,
        MessageDialogResult::Custom(label) if label == labels.for_process && remember => {
            Approval::ForProcess(REMEMBER)
        }
        _ => Approval::Deny,
    }
}

pub(crate) fn message(request: &ApprovalRequest) -> String {
    let mut lines = vec![
        trf(
            "{} wants to sign with SSH key \u{201c}{}\u{201d}.",
            "{} хочет подписать ключом SSH \u{201c}{}\u{201d}.",
            &[&requester(request.peer.as_ref()), &request.key_title],
        ),
        String::new(),
        trf("Key: {}", "Ключ: {}", &[&request.fingerprint]),
        trf(
            "Host: {}",
            "Сервер: {}",
            &[request.host.as_deref().unwrap_or(tr(
                "unknown (key allowed for any host)",
                "неизвестен (ключ разрешён для любого сервера)",
            ))],
        ),
    ];
    if let Some(destination) = &request.destination {
        lines.push(trf("Server key: {}", "Ключ сервера: {}", &[destination]));
    }
    if let Some(exe) = request.peer.as_ref().and_then(|p| p.exe.as_deref()) {
        lines.push(trf("Program: {}", "Программа: {}", &[exe]));
    }
    if request.forwarded {
        lines.push(String::new());
        lines.push(
            tr(
                "Forwarded: the request comes from a remote server through agent forwarding.",
                "Переадресация: запрос пришёл с удалённого сервера через проброс агента.",
            )
            .into(),
        );
    }
    lines.join("\n")
}

fn requester(peer: Option<&Peer>) -> String {
    peer.map_or_else(
        || tr("An unknown program", "Неизвестная программа").to_owned(),
        |p| format!("{} (pid {})", app_name(p.exe.as_deref()), p.pid),
    )
}

/// Bundle name for macOS apps (`/Applications/iTerm.app/Contents/MacOS/iTerm2` → `iTerm`),
/// else the executable file name.
fn app_name(exe: Option<&str>) -> String {
    let Some(path) = exe.map(Path::new) else {
        return tr("Unknown program", "Неизвестная программа").to_owned();
    };
    let bundle = path.ancestors().find_map(|a| {
        a.file_name()?
            .to_str()?
            .strip_suffix(".app")
            .map(str::to_owned)
    });
    bundle
        .or_else(|| Some(path.file_name()?.to_string_lossy().into_owned()))
        .unwrap_or_else(|| tr("Unknown program", "Неизвестная программа").to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn request(forwarded: bool, start_time: Option<u64>) -> ApprovalRequest {
        ApprovalRequest {
            key_title: "GitHub".into(),
            fingerprint: "SHA256:abc".into(),
            host: Some("*.github.com".into()),
            destination: Some("SHA256:server".into()),
            forwarded,
            peer: Some(Peer {
                pid: 4242,
                start_time,
                exe: Some("/Applications/iTerm.app/Contents/MacOS/iTerm2".into()),
            }),
        }
    }

    #[test]
    fn verification_requires_a_positive_one_time_choice_and_a_fresh_success() {
        assert_eq!(
            verify_choice(true, Approval::Deny, || panic!("no prompt")),
            Approval::Deny
        );
        assert_eq!(
            verify_choice(true, Approval::ForProcess(REMEMBER), || panic!(
                "not remembered"
            )),
            Approval::Deny
        );
        assert_eq!(
            verify_choice(true, Approval::Once, || false),
            Approval::Deny
        );
        assert_eq!(verify_choice(true, Approval::Once, || true), Approval::Once);
        assert_eq!(
            verify_choice(false, Approval::ForProcess(REMEMBER), || panic!("disabled")),
            Approval::ForProcess(REMEMBER)
        );
    }

    #[test]
    fn message_names_program_key_host_and_forwarding() {
        let text = message(&request(true, Some(1)));
        for part in [
            "iTerm (pid 4242) wants to sign with SSH key \u{201c}GitHub\u{201d}",
            "Key: SHA256:abc",
            "Host: *.github.com",
            "Server key: SHA256:server",
            "Program: /Applications/iTerm.app/Contents/MacOS/iTerm2",
            "Forwarded:",
        ] {
            assert!(text.contains(part), "{part:?} missing in {text:?}");
        }
        let local = message(&request(false, Some(1)));
        assert!(!local.contains("Forwarded"));
    }

    #[test]
    fn message_without_peer_or_host() {
        let text = message(&ApprovalRequest {
            host: None,
            destination: None,
            peer: None,
            ..request(false, None)
        });
        assert!(text.starts_with("An unknown program wants"));
        assert!(text.contains("Host: unknown"));
        assert!(!text.contains("Server key") && !text.contains("Program:"));
    }

    #[test]
    fn plain_executable_name_without_bundle() {
        assert_eq!(app_name(Some("/usr/bin/ssh")), "ssh");
        assert_eq!(app_name(None), "Unknown program");
    }

    #[test]
    fn only_exact_labels_approve_and_close_denies() {
        let custom = |s: &str| MessageDialogResult::Custom(s.into());
        let l = labels();
        assert_eq!(answer(&custom(l.once), &l, false), Approval::Once);
        assert_eq!(
            answer(&custom(l.for_process), &l, true),
            Approval::ForProcess(REMEMBER)
        );
        assert_eq!(answer(&custom(l.for_process), &l, false), Approval::Deny);
        assert_eq!(answer(&custom(l.deny), &l, true), Approval::Deny);
        assert_eq!(
            answer(&MessageDialogResult::Cancel, &l, true),
            Approval::Deny
        );
        assert_eq!(answer(&MessageDialogResult::Yes, &l, true), Approval::Deny);
    }

    #[test]
    fn remembering_needs_local_request_with_start_time() {
        assert!(can_remember(&request(false, Some(1))));
        assert!(!can_remember(&request(true, Some(1))));
        assert!(!can_remember(&request(false, None)));
    }
}
