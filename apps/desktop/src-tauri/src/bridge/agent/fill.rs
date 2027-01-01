//! Agent-triggered filling: approval precedes a one-use paired-extension credential read.

use rs_pass_bridge::{
    AgentFilled, Browser, BrowserFillStatus, BrowserFrame, Credentials, ErrorCode, PairToken, Peer,
    SafariFillTicket,
};
use rs_pass_model::{ItemId, ItemKind, ItemType};
use rs_pass_vault::Scope;

use super::super::handlers::{Ctx, code, suggest};
use super::{approve, count_reveal, log_use};
use crate::agents::browser_fill::{Claimant, FillRequest, LIFETIME};
use crate::agents::{AgentAsk, AgentPrefs, AskAction, shown};
use crate::state::Session;

pub(super) fn request(
    ctx: &Ctx<'_>,
    prefs: &AgentPrefs,
    agent: &str,
    item_id: &str,
    url: &str,
    browser: Browser,
    frame: Option<&BrowserFrame>,
) -> Result<AgentFilled, ErrorCode> {
    if !matches!(
        browser,
        Browser::Chrome | Browser::Firefox | Browser::Safari
    ) || !valid_url(url)
    {
        return Err(ErrorCode::InvalidRequest);
    }
    if frame.is_some_and(|f| f.id == 0 || f.id > i32::MAX as u32 || !valid_url(&f.url)) {
        return Err(ErrorCode::InvalidRequest);
    }
    let item = item_id
        .parse::<ItemId>()
        .map_err(|_| ErrorCode::InvalidRequest)?;
    let s = ctx.session;
    let generation = s.generation();
    let (vault, line) = target(s, prefs, item, url, generation)?;
    if let Some(frame) = frame {
        target(s, prefs, item, &frame.url, generation)?;
    }
    let request = FillRequest {
        owner: ctx.conn,
        generation,
        browser,
        item,
        vault,
        url: url.to_owned(),
        frame: frame.cloned(),
        agent: agent.to_owned(),
        line,
    };
    let (ticket, receiver) = s.browser_fills.insert(request)?;
    if browser != Browser::Safari && !(ctx.dispatch_fill)(browser, &ticket, url, frame) {
        s.browser_fills.finish(&ticket);
        return Ok(AgentFilled {
            status: BrowserFillStatus::NotFilled,
        });
    }
    let status = receiver
        .recv_timeout(LIFETIME)
        .unwrap_or_else(|_| s.browser_fills.finish(&ticket));
    // Completion normally removed it; a cancelled receiver must never leave a live ticket.
    s.browser_fills.finish(&ticket);
    Ok(AgentFilled { status })
}

fn valid_url(text: &str) -> bool {
    if text.len() > 2048 || shown(text, 2048) != text {
        return false;
    }
    url::Url::parse(text).is_ok_and(|u| {
        matches!(u.scheme(), "http" | "https")
            && u.host_str().is_some()
            && u.username().is_empty()
            && u.password().is_none()
            && u.as_str() == text
    })
}

fn target(
    s: &Session,
    prefs: &AgentPrefs,
    item: ItemId,
    url: &str,
    generation: u64,
) -> Result<(rs_pass_model::VaultId, String), ErrorCode> {
    s.with_item_vault(item, |v| {
        if s.generation() != generation {
            return Err(crate::error::ErrorCode::Locked.into());
        }
        if !prefs.allows(v.id()) {
            return Ok(Err(ErrorCode::VaultNotAllowed));
        }
        let result = {
            let tier = v.tiers(Scope::Active).find(|tier| tier.id == item);
            match tier {
                Some(tier)
                    if tier.item_type == ItemType::Login
                        && tier
                            .urls
                            .iter()
                            .any(|u| rs_pass_autofill::match_url(url, u).is_some()) =>
                {
                    Ok((
                        v.id(),
                        format!("{} ({})", shown(&tier.title, 120), shown(&v.name()?, 64)),
                    ))
                }
                _ => Err(ErrorCode::UrlMismatch),
            }
        };
        Ok(result)
    })
    .map_err(code)?
}

pub(in crate::bridge) fn claim(
    ctx: &Ctx<'_>,
    peer: &Peer,
    token: &PairToken,
    ticket: &str,
    url: &str,
    frame: Option<&BrowserFrame>,
    safari_attempt: Option<&str>,
) -> Result<Credentials, ErrorCode> {
    let claimant = match (peer.browser, safari_attempt) {
        (Browser::Safari, Some(attempt)) => safari_claimant(token, attempt)?,
        (Browser::Chrome | Browser::Firefox, None) => Claimant::Port(ctx.conn),
        _ => return Err(ErrorCode::InvalidRequest),
    };
    let s = ctx.session;
    let request =
        s.browser_fills
            .claim_as(ticket, ctx.conn, peer.browser, url, frame, claimant.clone())?;
    check(s, &request)?;
    let used = [(request.vault, request.item)];
    let ask = AgentAsk {
        agent: request.agent.clone(),
        action: AskAction::Fill {
            browser: super::super::handlers::browser_name(request.browser).to_owned(),
            url: request.url.clone(),
            frame: request.frame.clone(),
        },
        items: vec![request.line.clone()],
        remember: None,
    };
    approve(ctx, &ask, "fill", &used, None)?;
    check(s, &request)?;
    count_reveal(ctx, request.item)?;
    let credentials = s
        .with_vault_id(request.vault, |v| {
            // Account lock covers generation and preferences checks through credential decryption.
            let result = check(s, &request).and_then(|()| {
                if !crate::pairing::is_paired(s, &peer.origin, Some(token)) {
                    return Err(ErrorCode::NotPaired);
                }
                if !s.browser_fills.valid(ticket, &claimant) {
                    return Err(ErrorCode::Denied);
                }
                let item = v.get(request.item).map_err(|_| ErrorCode::NotFound)?;
                if !matches!(&item.kind, ItemKind::Login(login) if login.urls.iter().any(|u| {
                    rs_pass_autofill::match_url(&request.url, u).is_some()
                })) {
                    return Err(ErrorCode::UrlMismatch);
                }
                let destination = request
                    .frame
                    .as_ref()
                    .map_or(request.url.as_str(), |f| &f.url);
                suggest::credentials(&item, destination)
            });
            Ok(result)
        })
        .map_err(code)??;
    log_use(s, &request.agent, "fill", &used, true);
    Ok(credentials)
}

pub(in crate::bridge) fn safari_claimant(
    token: &PairToken,
    attempt: &str,
) -> Result<Claimant, ErrorCode> {
    Ok(Claimant::Safari {
        token_hash: token.hash(),
        attempt: attempt.parse().map_err(|_| ErrorCode::InvalidRequest)?,
    })
}

pub(in crate::bridge) fn safari_tickets(
    s: &Session,
    url: &str,
) -> Result<Vec<SafariFillTicket>, ErrorCode> {
    if !valid_url(url) {
        return Err(ErrorCode::InvalidRequest);
    }
    let generation = s.generation();
    if !s.is_unlocked() || !s.prefs.get().ai_agents.enabled {
        return Ok(Vec::new());
    }
    Ok(s.browser_fills.safari_tickets(url, generation))
}

fn check(s: &Session, request: &FillRequest) -> Result<(), ErrorCode> {
    if s.generation() != request.generation {
        return Err(ErrorCode::Locked);
    }
    let prefs = s.prefs.get().ai_agents;
    if !prefs.enabled {
        return Err(ErrorCode::AgentsOff);
    }
    if !prefs.allows(request.vault) {
        return Err(ErrorCode::VaultNotAllowed);
    }
    Ok(())
}

#[cfg(test)]
mod tests;
