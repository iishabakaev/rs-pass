//! Answers to extension requests. Secrets leave only in `fill`, for a matching URL, and to an
//! AI agent after the user approved (`agent.rs`).

pub(super) mod suggest;

use rs_pass_bridge::{
    Browser, Call, CopyField, ErrorCode, Generated, PROTOCOL_VERSION, PairResult, PairToken, Peer,
    Request, Response, Status, SyncSummary,
};
use secrecy::ExposeSecret;
use zeroize::Zeroizing;

use crate::agents::{AgentAsk, Approval};
use crate::error::{CommandError, ErrorCode as AppCode};
use crate::item_view::parse_id;
use crate::pairing::is_paired;
use crate::state::Session;

type Encoded = Zeroizing<Vec<u8>>;

type DispatchFill<'a> =
    dyn Fn(Browser, &str, &str, Option<&rs_pass_bridge::BrowserFrame>) -> bool + 'a;

/// What a request may do outside the vault session; the app passes Tauri-backed actions.
pub struct Ctx<'a> {
    pub session: &'a Session,
    /// Shows the pairing dialog; the new installation's token once the user approved.
    pub ask_pairing: &'a dyn Fn(&Peer, &str) -> Option<PairToken>,
    pub focus_app: &'a dyn Fn(),
    /// Secret-access limit reached: ask for the master password in the desktop UI.
    pub reauth_needed: &'a dyn Fn(),
    /// Every attached vault now, as the app's header "Sync now".
    pub sync_now: &'a dyn Fn() -> Result<SyncSummary, ErrorCode>,
    /// This connection, for approvals remembered per AI agent.
    pub conn: u64,
    /// Shows the AI agent approval dialog.
    pub ask_agent: &'a dyn Fn(&AgentAsk) -> Approval,
    /// Brings up the unlock screen and waits; whether the vault is unlocked now.
    pub wait_unlock: &'a dyn Fn() -> bool,
    /// Secret-access limit says lock: lock the app now.
    pub lock_app: &'a dyn Fn(),
    /// Secret-free request event to already connected browser hosts.
    pub dispatch_fill: &'a DispatchFill<'a>,
}

#[cfg(test)]
pub fn handle(ctx: &Ctx<'_>, peer: &Peer, request: Request) -> rs_pass_bridge::Result<Encoded> {
    handle_with_changes(ctx, peer, request).0
}

/// Report a committed login write separately from the wire response.
pub(super) fn handle_with_changes(
    ctx: &Ctx<'_>,
    peer: &Peer,
    request: Request,
) -> (rs_pass_bridge::Result<Encoded>, bool) {
    let id = request.id;
    let paired = is_paired(ctx.session, &peer.origin, request.token.as_ref());
    let method = request.call.method();
    let mut changed = false;
    match answer(
        ctx,
        peer,
        paired,
        request.call,
        request.token.as_ref(),
        &mut changed,
    ) {
        Ok(encode) => (encode(id), changed),
        Err(code) => {
            tracing::warn!(method, ?code, "bridge call failed");
            (super::encode_error(id, code), false)
        }
    }
}

pub(super) type Answer = Box<dyn FnOnce(u64) -> rs_pass_bridge::Result<Encoded>>;

pub(super) fn ok<T: serde::Serialize + 'static>(value: T) -> Answer {
    Box::new(move |id| Response::encode_result(id, &value))
}

fn answer(
    ctx: &Ctx<'_>,
    peer: &Peer,
    paired: bool,
    call: Call,
    token: Option<&PairToken>,
    changed: &mut bool,
) -> Result<Answer, ErrorCode> {
    let session = ctx.session;
    match call {
        Call::Status => Ok(ok(Status {
            version: PROTOCOL_VERSION,
            paired,
            unlocked: session.is_unlocked(),
        })),
        // An agent never pairs and gets no extension method; an extension no agent method.
        call if peer.browser == Browser::Agent => super::agent::answer(ctx, peer, call),
        Call::AgentSearch { .. }
        | Call::AgentRun { .. }
        | Call::AgentCreate { .. }
        | Call::AgentFill { .. }
        | Call::AgentFillFrame { .. } => Err(ErrorCode::InvalidRequest),
        Call::Pair { code } => pair(ctx, peer, paired, &code),
        _ if !paired => Err(ErrorCode::NotPaired),
        Call::DiagnosticsPush(snapshot) => {
            let token = token.ok_or(ErrorCode::NotPaired)?;
            session
                .extension_diagnostics
                .push(token.hash(), peer.browser, snapshot)?;
            Ok(ok(serde_json::Value::Null))
        }
        Call::BrowserFillClaim { ticket, url, frame } => super::agent::fill::claim(
            ctx,
            peer,
            token.ok_or(ErrorCode::NotPaired)?,
            &ticket,
            &url,
            frame.as_ref(),
            None,
        )
        .map(ok),
        Call::BrowserFillDone { ticket, status } => {
            ctx.session
                .browser_fills
                .complete(&ticket, ctx.conn, status)?;
            Ok(ok(serde_json::Value::Null))
        }
        Call::SafariFillPoll { url } if peer.browser == Browser::Safari => {
            super::agent::fill::safari_tickets(session, &url).map(ok)
        }
        Call::SafariFillClaim {
            ticket,
            url,
            frame,
            attempt,
        } => super::agent::fill::claim(
            ctx,
            peer,
            token.ok_or(ErrorCode::NotPaired)?,
            &ticket,
            &url,
            frame.as_ref(),
            Some(&attempt),
        )
        .map(ok),
        Call::SafariFillDone {
            ticket,
            attempt,
            status,
        } if peer.browser == Browser::Safari => {
            let claimant =
                super::agent::fill::safari_claimant(token.ok_or(ErrorCode::NotPaired)?, &attempt)?;
            session
                .browser_fills
                .complete_as(&ticket, &claimant, status)?;
            Ok(ok(serde_json::Value::Null))
        }
        Call::SafariFillPoll { .. } | Call::SafariFillDone { .. } => Err(ErrorCode::InvalidRequest),
        Call::Suggest { url } => suggest::suggest(session, &url).map(ok),
        Call::Search { query, url } => suggest::search(session, &query, url.as_deref()).map(ok),
        call @ (Call::Fill { .. }
        | Call::Copy { .. }
        | Call::ConsumeHotp { .. }
        | Call::ConsumeCustomHotp { .. }
        | Call::Generate(_)) => secrets(ctx, call, changed),
        call @ (Call::PasskeyList { .. }
        | Call::PasskeyCreate { .. }
        | Call::PasskeyGet { .. }
        | Call::PasskeyFrameCreate { .. }
        | Call::PasskeyFrameGet { .. }) => passkeys(session, call),
        call @ (Call::LoginCheck { .. } | Call::LoginSave { .. }) => logins(session, call, changed),
        Call::OpenApp => {
            (ctx.focus_app)();
            Ok(ok(serde_json::Value::Null))
        }
        Call::Sync => (ctx.sync_now)().map(ok),
    }
}

/// `fill`, `copy`, `consume_hotp`, `generate`: the calls that hand out or place a secret.
fn secrets(ctx: &Ctx<'_>, call: Call, changed: &mut bool) -> Result<Answer, ErrorCode> {
    let session = ctx.session;
    match call {
        Call::Fill {
            id,
            url,
            vault,
            revision,
            add_site,
        } => {
            autofill_allowed(ctx, &id)?;
            suggest::fill(
                session,
                &id,
                &url,
                vault.as_deref(),
                revision.as_deref(),
                add_site,
            )
            .map(|(value, wrote)| {
                *changed = wrote;
                ok(value)
            })
        }
        Call::Copy { id, field } => {
            if field != CopyField::Username {
                autofill_allowed(ctx, &id)?;
            }
            copy(session, &id, field).map(|()| ok(serde_json::Value::Null))
        }
        Call::ConsumeHotp { id } => consume_hotp(ctx, &id, |value, delay| {
            session.clipboard.copy(value, delay)
        }),
        Call::ConsumeCustomHotp { id, source } => {
            consume_custom_hotp(ctx, &id, source, |value, delay| {
                session.clipboard.copy(value, delay)
            })
        }
        Call::Generate(params) => generate(session, params.unwrap_or_default().copy),
        // `answer` routes only the calls above here.
        _ => Err(ErrorCode::Internal),
    }
}

fn consume_hotp(
    ctx: &Ctx<'_>,
    id: &str,
    copy: impl FnOnce(Zeroizing<String>, std::time::Duration) -> crate::error::CommandResult<()>,
) -> Result<Answer, ErrorCode> {
    autofill_allowed(ctx, id)?;
    let id = parse_id(id).map_err(code)?;
    crate::commands::totp::hotp::consume_and_copy(ctx.session, id, copy).map_err(code)?;
    crate::commands::items::record_use(
        ctx.session,
        id,
        rs_pass_vault::ActivityAction::Copied,
        rs_pass_vault::ActivitySource::Browser,
    );
    Ok(ok(serde_json::Value::Null))
}

fn consume_custom_hotp(
    ctx: &Ctx<'_>,
    id: &str,
    source: rs_pass_bridge::CustomHotpSource,
    copy: impl FnOnce(Zeroizing<String>, std::time::Duration) -> crate::error::CommandResult<()>,
) -> Result<Answer, ErrorCode> {
    autofill_allowed(ctx, id)?;
    let id = parse_id(id).map_err(code)?;
    let source = match source {
        rs_pass_bridge::CustomHotpSource::Id(id) => crate::item_view::CustomHotpSource::Id(id),
        rs_pass_bridge::CustomHotpSource::Label(label) => {
            crate::item_view::CustomHotpSource::Label(label)
        }
    };
    let source = source.parse().map_err(code)?;
    crate::commands::totp::hotp::consume_from_and_copy(ctx.session, id, Some(source), copy)
        .map_err(code)?;
    crate::commands::items::record_use(
        ctx.session,
        id,
        rs_pass_vault::ActivityAction::Copied,
        rs_pass_vault::ActivitySource::Browser,
    );
    Ok(ok(serde_json::Value::Null))
}

fn passkeys(session: &Session, call: Call) -> Result<Answer, ErrorCode> {
    match call {
        Call::PasskeyList { rp_id, url } => super::passkeys::list(session, &rp_id, &url).map(ok),
        Call::PasskeyCreate {
            options,
            item_id,
            url,
        } => super::passkeys::create(session, &options, item_id.as_deref(), &url, None).map(ok),
        Call::PasskeyGet {
            options,
            credential_id,
            url,
        } => super::passkeys::get(session, &options, &credential_id, &url, None).map(ok),
        Call::PasskeyFrameCreate {
            options,
            item_id,
            url,
            top_origin,
        } => super::passkeys::create(
            session,
            &options,
            item_id.as_deref(),
            &url,
            Some(&top_origin),
        )
        .map(ok),
        Call::PasskeyFrameGet {
            options,
            credential_id,
            url,
            top_origin,
        } => {
            super::passkeys::get(session, &options, &credential_id, &url, Some(&top_origin)).map(ok)
        }
        // `answer` routes only the calls above here.
        _ => Err(ErrorCode::Internal),
    }
}

fn logins(session: &Session, call: Call, changed: &mut bool) -> Result<Answer, ErrorCode> {
    match call {
        Call::LoginCheck {
            username,
            password,
            url,
        } => super::logins::check(session, &url, &username, &password.0).map(ok),
        save @ Call::LoginSave { .. } => {
            super::logins::save(session, &save).map(|(value, wrote)| {
                *changed = wrote;
                ok(value)
            })
        }
        // `answer` routes only the calls above here.
        _ => Err(ErrorCode::Internal),
    }
}

fn autofill_allowed(ctx: &Ctx<'_>, id: &str) -> Result<(), ErrorCode> {
    let item = parse_id(id).map_err(code)?;
    if ctx.session.guard.check_session(item) == rs_pass_vault::guard::Verdict::Allow {
        Ok(())
    } else {
        (ctx.reauth_needed)();
        Err(ErrorCode::ReauthRequired)
    }
}

fn pair(ctx: &Ctx<'_>, peer: &Peer, paired: bool, code: &str) -> Result<Answer, ErrorCode> {
    if paired {
        return Ok(ok(PairResult {
            paired: true,
            token: None,
        }));
    }
    if code.len() != 6 || !code.bytes().all(|b| b.is_ascii_digit()) {
        return Err(ErrorCode::InvalidRequest);
    }
    match (ctx.ask_pairing)(peer, code) {
        Some(token) => Ok(ok(PairResult {
            paired: true,
            token: Some(token),
        })),
        None => Err(ErrorCode::PairingDenied),
    }
}

/// Browser label stored with a paired origin.
pub fn browser_name(browser: Browser) -> &'static str {
    match browser {
        Browser::Chrome => "chrome",
        Browser::Firefox => "firefox",
        Browser::Safari => "safari",
        Browser::Agent => "agent",
    }
}

#[expect(clippy::needless_pass_by_value, reason = "called as `map_err(code)`")]
pub(super) fn code(error: CommandError) -> ErrorCode {
    match error.code {
        AppCode::Locked => ErrorCode::Locked,
        AppCode::ReadOnly => ErrorCode::ReadOnly,
        AppCode::NotFound | AppCode::InvalidInput => ErrorCode::NotFound,
        _ => ErrorCode::Internal,
    }
}

pub(super) fn login_code(error: CommandError) -> ErrorCode {
    if error.code == AppCode::InvalidInput {
        ErrorCode::UrlMismatch
    } else {
        code(error)
    }
}

/// Needs no unlocked vault: the generator defaults are device-local.
fn generate(s: &Session, copy: bool) -> Result<Answer, ErrorCode> {
    let value = crate::commands::generator::generate_default(&s.prefs.get().generator)
        .map_err(|_| ErrorCode::Internal)?;
    let value = Zeroizing::new(value.expose_secret().to_owned());
    if !copy {
        return Ok(ok(Generated { password: value }));
    }
    let delay = std::time::Duration::from_secs(s.settings().clipboard_clear_seconds.into());
    s.clipboard.copy(value, delay).map_err(code)?;
    Ok(ok(serde_json::Value::Null))
}

fn copy(s: &Session, id: &str, field: CopyField) -> Result<(), ErrorCode> {
    let value = match field {
        CopyField::Username => {
            // Index tier: nothing decrypted.
            let id = parse_id(id).map_err(code)?;
            s.with_item_vault(id, |v| Ok(v.tier(id).and_then(|t| t.username.clone())))
                .map_err(code)?
                .filter(|u| !u.is_empty())
                .map(Zeroizing::new)
                .ok_or(ErrorCode::NotFound)?
        }
        CopyField::Password => crate::commands::items::reveal(s, id, "password").map_err(code)?,
        CopyField::Totp => crate::commands::items::reveal(s, id, crate::item_view::TOTP_CODE_FIELD)
            .map_err(code)?,
    };
    let delay = std::time::Duration::from_secs(s.settings().clipboard_clear_seconds.into());
    s.clipboard.copy(value, delay).map_err(code)?;
    let id = parse_id(id).map_err(code)?;
    crate::commands::items::record_use(
        s,
        id,
        rs_pass_vault::ActivityAction::Copied,
        rs_pass_vault::ActivitySource::Browser,
    );
    crate::commands::items::mark_used(s, id);
    Ok(())
}

#[cfg(test)]
mod tests;
