//! Requests of `rs-pass mcp` for AI agents (`docs/tech/ai-agents.md`): off unless Settings → AI
//! agents is on, only vaults on its allow-list, every secret use approved in a native dialog and
//! counted as a reveal toward the secret-access limits.

mod create;
mod fields;
pub(super) mod fill;

use std::collections::BTreeSet;
use std::time::Instant;

use rs_pass_bridge::{
    AgentItem, AgentSearchResult, AgentValues, Call, ErrorCode, Peer, RunInput, env_name_allowed,
};
use rs_pass_model::{ItemId, Reference, VaultId};
use rs_pass_vault::guard::Verdict;
use rs_pass_vault::{Scope, Vault};

use super::handlers::{Answer, Ctx, code, ok};
use crate::agents::{AgentAsk, AgentPrefs, Approval, AskAction, GrantField, RunGrant, log, shown};
use crate::state::Session;

/// Search results; only these items are decrypted (field names).
const MAX_RESULTS: usize = 50;
/// References in one `agent_run`.
const MAX_REFERENCES: usize = 20;

pub(super) fn answer(ctx: &Ctx<'_>, peer: &Peer, call: Call) -> Result<Answer, ErrorCode> {
    let prefs = ctx.session.prefs.get().ai_agents;
    if !prefs.enabled {
        return Err(ErrorCode::AgentsOff);
    }
    if !matches!(
        call,
        Call::AgentSearch { .. }
            | Call::AgentRun { .. }
            | Call::AgentCreate { .. }
            | Call::AgentFill { .. }
            | Call::AgentFillFrame { .. }
    ) {
        return Err(ErrorCode::InvalidRequest);
    }
    if !ctx.session.is_unlocked() && !(ctx.wait_unlock)() {
        return Err(ErrorCode::Locked);
    }
    let agent = shown(&peer.origin, 64);
    match call {
        Call::AgentFill {
            item_id,
            url,
            browser,
        } => fill::request(ctx, &prefs, &agent, &item_id, &url, browser, None).map(ok),
        Call::AgentFillFrame {
            item_id,
            url,
            browser,
            frame,
        } => fill::request(ctx, &prefs, &agent, &item_id, &url, browser, Some(&frame)).map(ok),
        Call::AgentSearch { query } => search(ctx.session, &prefs, &query).map(ok),
        Call::AgentRun {
            command,
            cwd,
            inputs,
        } => {
            let request = RunRequest {
                command: &command,
                cwd: &cwd,
                inputs: &inputs,
            };
            run(ctx, &prefs, &agent, &request).map(ok)
        }
        Call::AgentCreate {
            title,
            website,
            username,
            vault,
            item_id,
        } => {
            let request = create::Request {
                title,
                website,
                username,
                vault,
                item_id,
            };
            create::create(ctx, &prefs, &agent, request).map(ok)
        }
        // Checked above.
        _ => Err(ErrorCode::InvalidRequest),
    }
}

fn search(s: &Session, prefs: &AgentPrefs, query: &str) -> Result<AgentSearchResult, ErrorCode> {
    let items = s
        .with_account(|a| {
            let mut out = Vec::new();
            for v in a.vaults().iter().filter(|v| prefs.allows(v.id())) {
                let room = MAX_RESULTS - out.len();
                if room == 0 {
                    break;
                }
                let hits = if query.trim().is_empty() {
                    v.list(Scope::Active)?
                } else {
                    v.search(query, Scope::Active)?
                };
                let name = v.name()?;
                out.extend(
                    hits.iter()
                        .take(room)
                        .filter_map(|tier| agent_item(v, &name, tier)),
                );
            }
            Ok(out)
        })
        .map_err(code)?;
    Ok(AgentSearchResult { items })
}

/// Index tier plus the names of fields that hold a value; never a value, notes or custom text.
fn agent_item(v: &Vault, vault_name: &str, tier: &rs_pass_model::IndexTier) -> Option<AgentItem> {
    let item = v.get(tier.id).ok()?;
    Some(AgentItem {
        id: tier.id.to_string(),
        vault: v.id().to_string(),
        vault_name: vault_name.to_owned(),
        title: tier.title.clone(),
        kind: crate::item_view::kind_name(tier.item_type),
        username: tier.username.clone().filter(|u| !u.is_empty()),
        websites: tier.urls.iter().map(|u| u.url.clone()).collect(),
        tags: tier.tags.clone(),
        fields: fields::names(&item),
    })
}

struct RunRequest<'a> {
    command: &'a str,
    cwd: &'a str,
    inputs: &'a [RunInput],
}

/// A reference resolved to an item field of an allowed vault; no value read yet.
struct Target {
    vault: VaultId,
    item: ItemId,
    field: String,
    identity: GrantField,
    /// "Title (vault): field" for the dialog.
    line: String,
}

fn run(
    ctx: &Ctx<'_>,
    prefs: &AgentPrefs,
    agent: &str,
    request: &RunRequest<'_>,
) -> Result<AgentValues, ErrorCode> {
    let s = ctx.session;
    let generation = s.generation();
    let inputs = request.inputs;
    let files = inputs.iter().filter(|i| i.name.is_none()).count();
    let names_ok = inputs
        .iter()
        .filter_map(|i| i.name.as_deref())
        .all(env_name_allowed);
    if inputs.is_empty() || inputs.len() > MAX_REFERENCES || files > 1 || !names_ok {
        return Err(ErrorCode::InvalidRequest);
    }
    let targets = inputs
        .iter()
        .map(|i| {
            let r = Reference::parse(&i.reference).ok_or(ErrorCode::InvalidRequest)?;
            resolve(s, prefs, &r)
        })
        .collect::<Result<Vec<_>, _>>()?;
    let lines = inputs.iter().zip(&targets).map(|(i, t)| {
        let into = i.name.as_deref().unwrap_or("{} (file)");
        format!("{into} \u{2190} {}", t.line)
    });
    let ask = AgentAsk {
        agent: agent.to_owned(),
        action: AskAction::Run {
            command: shown(request.command, 600),
            cwd: shown(request.cwd, 300),
        },
        items: lines.collect(),
        remember: Some(std::time::Duration::from_mins(prefs.minutes().into())),
    };
    let used: Vec<(VaultId, ItemId)> = dedup(targets.iter().map(|t| (t.vault, t.item)));
    let scope = RunGrant {
        command: request.command.to_owned(),
        cwd: request.cwd.to_owned(),
        bindings: inputs
            .iter()
            .zip(&targets)
            .map(|(i, t)| (i.name.clone(), t.vault, t.item, t.identity.clone()))
            .collect(),
    };
    approve(ctx, &ask, "run", &used, Some(&scope))?;
    for (_, item) in &used {
        count_reveal(ctx, *item)?;
    }
    let values = targets
        .iter()
        .map(|t| {
            let item = s
                .with_vault_id(t.vault, |v| {
                    if s.generation() != generation {
                        return Err(crate::error::ErrorCode::Locked.into());
                    }
                    Ok(v.get(t.item)?)
                })
                .map_err(code)?;
            let (identity, value) = fields::resolved(&item, &t.field).ok_or(ErrorCode::NotFound)?;
            if identity != t.identity {
                return Err(ErrorCode::Denied);
            }
            Ok(value)
        })
        .collect::<Result<Vec<_>, _>>()?;
    log_use(s, agent, "run", &used, true);
    Ok(AgentValues { values })
}

fn dedup(pairs: impl Iterator<Item = (VaultId, ItemId)>) -> Vec<(VaultId, ItemId)> {
    let mut seen = BTreeSet::new();
    pairs.filter(|(_, item)| seen.insert(*item)).collect()
}

/// Reuses only an exact command approval; writes carry no scope. A denial is logged.
fn approve(
    ctx: &Ctx<'_>,
    ask: &AgentAsk,
    tool: &str,
    used: &[(VaultId, ItemId)],
    scope: Option<&RunGrant>,
) -> Result<(), ErrorCode> {
    let s = ctx.session;
    let generation = s.generation();
    if ask.remember.is_some()
        && scope.is_some_and(|run| s.agent_grants.covers(ctx.conn, generation, run))
    {
        return Ok(());
    }
    match (ctx.ask_agent)(ask) {
        Approval::Deny => {
            log_use(s, &ask.agent, tool, used, false);
            Err(ErrorCode::Denied)
        }
        Approval::For(length) if ask.remember.is_some() => {
            if let Some(scope) = scope {
                s.agent_grants
                    .add(ctx.conn, generation, scope.clone(), length);
            }
            Ok(())
        }
        Approval::Once | Approval::For(_) => Ok(()),
    }
}

/// One reveal per item and request, as a copy in the app.
fn count_reveal(ctx: &Ctx<'_>, item: ItemId) -> Result<(), ErrorCode> {
    match ctx.session.guard.check(item, Instant::now()) {
        Verdict::Allow => Ok(()),
        Verdict::Reauth => {
            (ctx.reauth_needed)();
            Err(ErrorCode::ReauthRequired)
        }
        Verdict::Lock => {
            (ctx.lock_app)();
            Err(ErrorCode::Locked)
        }
    }
}

fn log_use(s: &Session, agent: &str, tool: &str, used: &[(VaultId, ItemId)], allowed: bool) {
    let at_ms = crate::item_view::now().0;
    log::append(
        &s.data_dir,
        used.iter().map(|(vault, item)| log::Entry {
            at_ms,
            agent: agent.to_owned(),
            tool: tool.to_owned(),
            item: Some(item.to_string()),
            vault: Some(vault.to_string()),
            allowed,
        }),
    );
}

/// `vault`: id, unique id prefix, or `-` for every allowed vault; `item`: id or exact title
/// (case-insensitive), unique; never fuzzy, so a new item cannot change what a reference reads.
fn resolve(s: &Session, prefs: &AgentPrefs, r: &Reference) -> Result<Target, ErrorCode> {
    s.with_account(|a| {
        let vaults: Vec<&Vault> = a.vaults().iter().collect();
        let candidates: Vec<&Vault> = if r.vault == "-" {
            vaults
                .into_iter()
                .filter(|v| prefs.allows(v.id()))
                .collect()
        } else {
            let prefix = r.vault.trim().to_ascii_lowercase();
            let found: Vec<&Vault> = vaults
                .into_iter()
                .filter(|v| !prefix.is_empty() && v.id().to_string().starts_with(&prefix))
                .collect();
            match found.as_slice() {
                [one] if prefs.allows(one.id()) => found,
                [_] => return Ok(Err(ErrorCode::VaultNotAllowed)),
                [] => return Ok(Err(ErrorCode::NotFound)),
                _ => return Ok(Err(ErrorCode::Ambiguous)),
            }
        };
        Ok(find_item(&candidates, r))
    })
    .map_err(code)?
}

fn find_item(vaults: &[&Vault], r: &Reference) -> Result<Target, ErrorCode> {
    let by_id = r.item.parse::<ItemId>().ok();
    let mut hits = vaults.iter().flat_map(|v| {
        v.tiers(Scope::Active)
            .filter(|t| match by_id {
                Some(id) => t.id == id,
                None => t.title.trim().eq_ignore_ascii_case(r.item.trim()),
            })
            .map(move |t| (*v, t.id, t.title.clone()))
    });
    let (v, id, title) = match (hits.next(), hits.next()) {
        (Some(hit), None) => hit,
        (None, _) => return Err(ErrorCode::NotFound),
        (Some(_), Some(_)) => return Err(ErrorCode::Ambiguous),
    };
    let item = v.get(id).map_err(|_| ErrorCode::NotFound)?;
    let (identity, _value) = fields::resolved(&item, &r.field).ok_or(ErrorCode::NotFound)?;
    // Vault text too: a shared vault's members choose titles.
    let vault_name = shown(&v.name().unwrap_or_default(), 64);
    Ok(Target {
        vault: v.id(),
        item: id,
        field: r.field.clone(),
        identity,
        line: format!(
            "{} ({vault_name}): {}",
            shown(&title, 120),
            shown(&r.field, 64)
        ),
    })
}

#[cfg(test)]
mod tests;
