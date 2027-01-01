//! `otpauth://` links opened in the app (iOS "Set Up Codes In", `docs/product/mobile.md` §
//! Autofill): held in `Session` (never sent to the webview), applied to a login or saved as a
//! one-time password item.

use rs_pass_diagnostics::Step;
use rs_pass_model::{Item, ItemId, ItemKind, ItemType};
use rs_pass_vault::Scope;
use serde::{Deserialize, Serialize};
use specta::Type;
use tauri::AppHandle;
use tauri_specta::Event;

use crate::commands::blocking;
use crate::commands::items::{qualified, revision};
use crate::error::{CommandResult, ErrorCode, command};
use crate::item_view::{self, parse_id, parse_vault_id};
use crate::state::Session;

/// Logins listed for one link (matches or search hits).
const MAX_LOGINS: usize = 20;

/// A setup link is waiting; the UI asks `totp_setup_pending` once unlocked.
#[derive(Debug, Clone, Serialize, Type, Event)]
#[tauri_specta(event_name = "totp://setup-received")]
pub struct TotpSetupReceived;

#[derive(Debug, Serialize, Type)]
pub struct TotpSetup {
    pub request_id: String,
    pub remaining_ms: u32,
    pub issuer: Option<String>,
    pub account: Option<String>,
    /// Matching logins best first, or the search hits for `query`.
    pub logins: Vec<TotpSetupLogin>,
}

#[derive(Debug, Serialize, Type)]
pub struct TotpSetupLogin {
    pub target: TotpSetupTarget,
    pub title: String,
    pub username: Option<String>,
    /// Already holds a one-time password: adding replaces it.
    pub has_code: bool,
}

#[derive(Debug, Deserialize, Serialize, Type)]
pub struct TotpSetupTarget {
    pub vault_id: String,
    pub id: String,
    pub revision: String,
}

/// Keeps the last valid `otpauth://` URL of `urls` (`RunEvent::Opened`) and tells the UI.
#[cfg(target_os = "ios")]
pub fn receive(app: &AppHandle, urls: &[tauri::Url]) {
    use tauri::Manager as _;
    let Some(s) = app.try_state::<Session>() else {
        return;
    };
    if hold_latest(&s, urls) {
        let _ = TotpSetupReceived.emit(app);
    }
}

#[cfg(any(target_os = "ios", test))]
fn hold_latest(s: &Session, urls: &[tauri::Url]) -> bool {
    urls.iter()
        .rev()
        .any(|url| url.scheme() == "otpauth" && hold(s, url.as_str()).is_ok())
}

/// A valid warm link supersedes any queued cold launch, even after dismissal.
#[cfg(any(target_os = "ios", test))]
fn hold(s: &Session, uri: &str) -> CommandResult<()> {
    s.hold_setup(uri, None)
}

/// The waiting link (label only) with the logins to offer; `query` searches all logins instead.
/// `None` when nothing waits. Showing it lets the next lock drop it.
#[tauri::command]
#[specta::specta]
pub async fn totp_setup_pending(
    app: AppHandle,
    query: Option<String>,
) -> CommandResult<Option<TotpSetup>> {
    command(Step::Totp, async {
        #[cfg(target_os = "ios")]
        let handle = app.clone();
        blocking(app, move |s| {
            #[cfg(target_os = "ios")]
            hold_launch_url(&handle, s);
            pending(s, query.as_deref().unwrap_or("").trim())
        })
        .await
    })
    .await
}

/// The link that cold-started the app (`LaunchUrl.swift`), unless a newer one already waits.
#[cfg(target_os = "ios")]
fn hold_launch_url(app: &AppHandle, s: &Session) {
    use rs_pass_tauri_plugin::MobileExt as _;
    if let Ok(Some(link)) = app.rs_pass().launch_url_take() {
        let _ = s.hold_setup(&link.url, Some((link.id, link.received_ms)));
    }
}

fn pending(s: &Session, query: &str) -> CommandResult<Option<TotpSetup>> {
    let (generation, request_id, issuer, account) = {
        let code = s.pending_code();
        let Some(code) = code.as_ref() else {
            return Ok(None);
        };
        if !s.is_unlocked() {
            return Err(ErrorCode::Locked.into());
        }
        (
            s.generation(),
            code.id.clone(),
            code.totp.issuer.clone(),
            code.totp.account.clone(),
        )
    };
    let logins = search(s, query, issuer.as_deref(), account.as_deref())?;
    finish_search(
        s,
        generation,
        TotpSetup {
            request_id,
            remaining_ms: 0,
            issuer,
            account,
            logins,
        },
    )
}

fn search(
    s: &Session,
    query: &str,
    issuer: Option<&str>,
    account: Option<&str>,
) -> CommandResult<Vec<TotpSetupLogin>> {
    s.with_account(|a| {
        let mut out = Vec::new();
        for v in a.vaults().iter().filter(|v| v.writable()) {
            let tiers = if query.is_empty() {
                let all = v.list(Scope::Active)?;
                rs_pass_autofill::rank_for_code(issuer, account, &all)
                    .into_iter()
                    .cloned()
                    .collect()
            } else {
                v.search(query, Scope::Active)?
            };
            for tier in tiers.into_iter().filter(|t| t.item_type == ItemType::Login) {
                let current = v.current_revision(tier.id)?;
                let item = &current.item;
                if item.deleted_at.is_some() {
                    continue;
                }
                let ItemKind::Login(login) = &item.kind else {
                    continue;
                };
                out.push(TotpSetupLogin {
                    target: TotpSetupTarget {
                        vault_id: v.id().to_string(),
                        id: tier.id.to_string(),
                        revision: revision(item, current.hlc, current.device),
                    },
                    title: item.title.clone(),
                    username: item.index_tier().username,
                    has_code: login.totp.is_some(),
                });
                if out.len() == MAX_LOGINS {
                    return Ok(out);
                }
            }
        }
        Ok(out)
    })
}

/// The search can outlive the session or be overtaken by a new link. Reacquire the
/// queue only after releasing the account, and measure the remaining time now.
fn finish_search(
    s: &Session,
    generation: u64,
    mut setup: TotpSetup,
) -> CommandResult<Option<TotpSetup>> {
    let mut pending = s.pending_code();
    s.ensure_generation(generation)?;
    let Some(code) = pending.as_mut().filter(|c| c.id == setup.request_id) else {
        return Ok(None);
    };
    setup.remaining_ms = code.remaining_ms();
    if setup.remaining_ms == 0 {
        return Ok(None);
    }
    code.shown = true;
    Ok(Some(setup))
}

/// Confirm the displayed revision, or save a standalone code in the personal vault.
/// Returns the qualified item key for navigation.
#[tauri::command]
#[specta::specta]
pub async fn totp_setup_apply(
    app: AppHandle,
    request_id: String,
    target: Option<TotpSetupTarget>,
    replace: bool,
) -> CommandResult<String> {
    command(Step::Totp, async {
        #[cfg(target_os = "ios")]
        let handle = app.clone();
        let id = blocking(app, move |s| {
            apply(s, &request_id, target.as_ref(), replace)
        })
        .await?;
        #[cfg(target_os = "ios")]
        crate::mobile::locked::refresh_later(&handle);
        Ok(id)
    })
    .await
}

fn decide<T>(
    s: &Session,
    request_id: &str,
    action: impl FnOnce(&crate::state::PendingCode) -> CommandResult<T>,
) -> CommandResult<T> {
    let mut pending = s.pending_code();
    let code = pending
        .as_ref()
        .filter(|code| code.shown && code.id == request_id)
        .ok_or(ErrorCode::NotFound)?;
    let result = action(code)?;
    *pending = None;
    Ok(result)
}

fn apply(
    s: &Session,
    request_id: &str,
    target: Option<&TotpSetupTarget>,
    replace: bool,
) -> CommandResult<String> {
    decide(s, request_id, |code| match target {
        Some(target) => {
            let vault = parse_vault_id(&target.vault_id)?;
            let id = parse_id(&target.id)?;
            s.with_vault_id(vault, |v| {
                let mut reason = ErrorCode::ItemChanged;
                v.edit_current(id, |item, hlc, device| {
                    if revision(item, hlc, device) != target.revision {
                        return Ok(None);
                    }
                    let ItemKind::Login(login) = &mut item.kind else {
                        return Ok(None);
                    };
                    if login.totp.is_some() != replace {
                        reason = ErrorCode::InvalidInput;
                        return Ok(None);
                    }
                    if code.remaining_ms() == 0 {
                        reason = ErrorCode::NotFound;
                        return Ok(None);
                    }
                    login.totp = Some(code.totp.uri.clone());
                    Ok(Some(()))
                })?
                .ok_or(reason)?;
                Ok(qualified(vault, id))
            })
        }
        None if replace => Err(ErrorCode::InvalidInput.into()),
        None => s.with_vault(|v| {
            if code.remaining_ms() == 0 {
                return Err(ErrorCode::NotFound.into());
            }
            let totp = code.totp.clone();
            let created = item_view::now();
            let title = totp
                .issuer
                .clone()
                .or_else(|| totp.account.clone())
                .unwrap_or_default();
            let id = ItemId::new_random();
            v.put(Item {
                id,
                vault_id: v.id(),
                title,
                tags: Vec::new(),
                favorite: false,
                notes: None,
                custom: Vec::new(),
                created,
                modified: created,
                kind: ItemKind::Totp(totp),
                deleted_at: None,
                attachments: rs_pass_model::Attachments::default(),
            })?;
            Ok(qualified(v.id(), id))
        }),
    })
}

fn cancel(s: &Session, request_id: &str) -> CommandResult<()> {
    decide(s, request_id, |code| {
        s.with_account(|_| {
            if code.remaining_ms() == 0 {
                return Err(ErrorCode::NotFound.into());
            }
            Ok(())
        })
    })
}

/// Drop just the displayed request.
#[tauri::command]
#[specta::specta]
pub async fn totp_setup_cancel(app: AppHandle, request_id: String) -> CommandResult<()> {
    command(Step::Totp, async {
        blocking(app, move |s| cancel(s, &request_id)).await
    })
    .await
}

#[cfg(test)]
mod tests;
