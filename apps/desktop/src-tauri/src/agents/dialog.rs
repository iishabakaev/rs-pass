//! Approval of an AI agent request as a native dialog (no script in the webview can answer
//! it); works with the main window hidden.

use std::sync::mpsc;
use std::sync::{Mutex, PoisonError};
use std::time::Duration;

use tauri::AppHandle;
use tauri_plugin_dialog::{
    DialogExt, MessageDialogButtons, MessageDialogKind, MessageDialogResult,
};

use super::{AgentAsk, Approval, AskAction};
use crate::native_text::{tr, trf};

/// Unanswered dialog = deny (the dialog stays open; a late answer is ignored).
pub const ANSWER_TIMEOUT: Duration = Duration::from_secs(110);

/// One agent dialog at a time.
static TURN: Mutex<()> = Mutex::new(());

struct Labels {
    once: &'static str,
    /// With its length; `None` when the request cannot be remembered.
    remember: Option<(String, Duration)>,
    deny: &'static str,
}

fn labels(remember: Option<Duration>) -> Labels {
    Labels {
        once: tr("Allow once", "Разрешить один раз"),
        remember: remember.map(|length| {
            let minutes = (length.as_secs() / 60).to_string();
            let label = trf(
                "Allow this command {} min",
                "Разрешить команду на {} мин",
                &[&minutes],
            );
            (label, length)
        }),
        deny: tr("Deny", "Запретить"),
    }
}

pub fn ask(app: &AppHandle, request: &AgentAsk) -> Approval {
    let _turn = TURN.lock().unwrap_or_else(PoisonError::into_inner);
    let labels = labels(request.remember);
    let (tx, rx) = mpsc::channel();
    app.dialog()
        .message(message(request))
        .title(tr("rs-pass: AI agent", "rs-pass: ИИ-агент"))
        .kind(MessageDialogKind::Warning)
        .buttons(buttons(&labels))
        .show_with_result(move |result| {
            let _ = tx.send(result);
        });
    rx.recv_timeout(ANSWER_TIMEOUT)
        .map_or(Approval::Deny, |result| answer(&result, &labels))
}

/// Deny in the cancel slot: Esc and closing report it.
fn buttons(labels: &Labels) -> MessageDialogButtons {
    match &labels.remember {
        Some((remember, _)) => MessageDialogButtons::YesNoCancelCustom(
            labels.once.into(),
            remember.clone(),
            labels.deny.into(),
        ),
        None => MessageDialogButtons::OkCancelCustom(labels.once.into(), labels.deny.into()),
    }
}

/// Only an exact button label approves; anything else (close, unknown) denies.
fn answer(result: &MessageDialogResult, labels: &Labels) -> Approval {
    match (result, &labels.remember) {
        (MessageDialogResult::Custom(label), _) if label == labels.once => Approval::Once,
        (MessageDialogResult::Custom(label), Some((remember, length))) if label == remember => {
            Approval::For(*length)
        }
        _ => Approval::Deny,
    }
}

pub(crate) fn message(request: &AgentAsk) -> String {
    let agent = &request.agent;
    let mut lines = Vec::new();
    match &request.action {
        AskAction::Run { command, cwd } => {
            lines.push(trf(
                "AI agent \u{201c}{}\u{201d} wants to run a command with secrets.",
                "ИИ-агент \u{201c}{}\u{201d} хочет запустить команду с секретами.",
                &[agent],
            ));
            lines.push(String::new());
            lines.push(trf("Command: {}", "Команда: {}", &[command]));
            lines.push(trf("Folder: {}", "Папка: {}", &[cwd]));
            lines.push(String::new());
            lines.push(tr("Secrets:", "Секреты:").to_owned());
            lines.extend(request.items.iter().map(|i| format!("  {i}")));
            lines.push(String::new());
            lines.push(
                tr(
                    "The command gets the values; the agent sees its output with them masked. A command can still send them elsewhere: allow only commands you trust.",
                    "Команда получит значения; агент увидит её вывод, где они скрыты. Команда всё равно может их куда-то отправить: разрешайте только команды, которым доверяете.",
                )
                .to_owned(),
            );
            lines.push(
                tr(
                    "Remembering applies only to this command, folder and exact secret bindings in this agent process, until expiry or lock. It does not pin executable or script contents.",
                    "Запоминание действует только для этой команды, папки и точных назначений секретов в этом процессе агента, до истечения срока или блокировки. Оно не фиксирует содержимое программ и скриптов.",
                )
                .to_owned(),
            );
        }
        AskAction::Fill {
            browser,
            url,
            frame,
        } => {
            lines.push(trf(
                "AI agent “{}” wants to fill a login in the browser.",
                "ИИ-агент «{}» хочет заполнить логин в браузере.",
                &[agent],
            ));
            lines.push(trf("Browser: {}", "Браузер: {}", &[browser]));
            lines.push(trf("Full URL: {}", "Полный URL: {}", &[url]));
            if let Some(frame) = frame {
                frame_destination(&mut lines, frame);
            }
            lines.extend(request.items.iter().map(|i| format!("  {i}")));
            lines.push(tr(
                "The page receives the username, password and time-based code. The agent receives only a delivery status. This does not submit the form. Allow only a page and agent you trust.",
                "Страница получит имя пользователя, пароль и временной код. Агент получит только статус доставки. Форма не отправляется. Разрешайте только странице и агенту, которым доверяете.",
            ).to_owned());
        }
        AskAction::Create {
            replace,
            website,
            username,
        } => {
            lines.push(trf(
                "AI agent \u{201c}{}\u{201d} wants to save a new generated password.",
                "ИИ-агент \u{201c}{}\u{201d} хочет сохранить новый сгенерированный пароль.",
                &[agent],
            ));
            lines.push(String::new());
            let target = if *replace {
                tr("Replace the password of:", "Заменить пароль в:")
            } else {
                tr("New login:", "Новый логин:")
            };
            lines.push(target.to_owned());
            lines.extend(request.items.iter().map(|i| format!("  {i}")));
            if let Some(site) = website {
                lines.push(trf("Website: {}", "Сайт: {}", &[site]));
            }
            if let Some(user) = username {
                lines.push(trf("Username: {}", "Имя пользователя: {}", &[user]));
            }
            lines.push(String::new());
            lines.push(
                tr(
                    "The agent learns that it was saved, not the password.",
                    "Агент узнает только, что пароль сохранён, но не сам пароль.",
                )
                .to_owned(),
            );
        }
    }
    lines.push(
        tr(
            "The agent name is reported by the agent itself.",
            "Имя агента сообщает сам агент.",
        )
        .to_owned(),
    );
    lines.join("\n")
}

fn frame_destination(lines: &mut Vec<String>, frame: &rs_pass_bridge::BrowserFrame) {
    lines.push(trf(
        "Embedded frame ID: {}",
        "ID встроенного фрейма: {}",
        &[&frame.id.to_string()],
    ));
    lines.push(trf(
        "Full frame URL: {}",
        "Полный URL фрейма: {}",
        &[&frame.url],
    ));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_exact_labels_approve_and_close_denies() {
        let remember = Duration::from_mins(15);
        let l = labels(Some(remember));
        let custom = |s: &str| MessageDialogResult::Custom(s.into());
        let label = l
            .remember
            .as_ref()
            .map(|(label, _)| label.clone())
            .unwrap_or_default();
        assert_eq!(answer(&custom(l.once), &l), Approval::Once);
        assert_eq!(answer(&custom(&label), &l), Approval::For(remember));
        assert_eq!(answer(&custom(l.deny), &l), Approval::Deny);
        assert_eq!(answer(&MessageDialogResult::Cancel, &l), Approval::Deny);
        assert_eq!(answer(&MessageDialogResult::Yes, &l), Approval::Deny);
        let writes = labels(None);
        assert_eq!(answer(&custom(&label), &writes), Approval::Deny);
    }
}
