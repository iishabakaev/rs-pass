//! `agent_create`: a password from the generator defaults saved into a new login or an existing
//! one (sign-ups, rotations); the agent gets where it went, never the value.

use rs_pass_bridge::{AgentCreated, ErrorCode};
use rs_pass_model::{Item, ItemId, ItemKind, ItemType, Login, SecretText, VaultId};
use secrecy::{ExposeSecret as _, SecretString};

use super::{Ctx, approve, code, log_use};
use crate::agents::{AgentAsk, AgentPrefs, AskAction, shown};
use crate::state::Session;

pub(super) struct Request {
    pub title: Option<String>,
    pub website: Option<String>,
    pub username: Option<String>,
    pub vault: Option<String>,
    pub item_id: Option<String>,
}

/// Where the password goes, checked before the dialog.
struct Target {
    vault: VaultId,
    vault_name: String,
    /// `None`: a new login.
    item: Option<ItemId>,
    title: String,
}

pub(super) fn create(
    ctx: &Ctx<'_>,
    prefs: &AgentPrefs,
    agent: &str,
    request: Request,
) -> Result<AgentCreated, ErrorCode> {
    let s = ctx.session;
    let website = clean(request.website);
    // Stored as the dialog shows them.
    let username = clean(request.username).map(|u| shown(&u, 200));
    let target = match &request.item_id {
        Some(id) => existing(s, prefs, id)?,
        None => new_target(
            s,
            prefs,
            request.vault.as_deref(),
            clean(request.title).map(|t| shown(&t, 200)),
            website.as_deref(),
        )?,
    };
    let ask = AgentAsk {
        agent: agent.to_owned(),
        action: AskAction::Create {
            replace: target.item.is_some(),
            website: website.as_deref().map(|w| shown(w, 200)),
            username: username.as_deref().map(|u| shown(u, 200)),
        },
        items: vec![format!(
            "{} ({})",
            shown(&target.title, 200),
            shown(&target.vault_name, 64)
        )],
        // A write is never covered by an earlier approval, nor approves later reads.
        remember: None,
    };
    let used = [(target.vault, target.item.unwrap_or_else(ItemId::new_random))];
    approve(ctx, &ask, "create", &used, None)?;
    let password = crate::commands::generator::generate_default(&s.prefs.get().generator)
        .map_err(|_| ErrorCode::Internal)?;
    let id = s
        .with_vault_id(target.vault, |v| {
            let item = if let Some(id) = target.item {
                with_password(v.get(id)?, password, username.as_deref())
            } else {
                let rule = v.default_url_rule()?;
                new_login(
                    &target.title,
                    website.as_deref(),
                    username.as_deref(),
                    &password,
                    rule,
                )
            };
            let id = item.id;
            v.put(item)?;
            Ok(id)
        })
        .map_err(code)?;
    log_use(s, agent, "create", &[(target.vault, id)], true);
    Ok(AgentCreated {
        id: id.to_string(),
        vault: target.vault.to_string(),
        title: target.title,
        replaced: target.item.is_some(),
    })
}

fn clean(text: Option<String>) -> Option<String> {
    text.map(|t| t.trim().to_owned()).filter(|t| !t.is_empty())
}

fn existing(s: &Session, prefs: &AgentPrefs, id: &str) -> Result<Target, ErrorCode> {
    let id: ItemId = id.parse().map_err(|_| ErrorCode::InvalidRequest)?;
    s.with_item_vault(id, |v| {
        let tier = v.tier(id).filter(|t| t.deleted_at.is_none());
        Ok(match tier {
            None => Err(ErrorCode::NotFound),
            Some(_) if !prefs.allows(v.id()) => Err(ErrorCode::VaultNotAllowed),
            Some(t) if t.item_type != ItemType::Login => Err(ErrorCode::InvalidRequest),
            Some(_) if !v.writable() => Err(ErrorCode::ReadOnly),
            Some(t) => Ok(Target {
                vault: v.id(),
                vault_name: v.name()?,
                item: Some(id),
                title: t.title.clone(),
            }),
        })
    })
    .map_err(code)?
}

/// `vault` (id or unique prefix) if given, else the first allowed writable vault in account
/// order (personal first).
fn new_target(
    s: &Session,
    prefs: &AgentPrefs,
    vault: Option<&str>,
    title: Option<String>,
    website: Option<&str>,
) -> Result<Target, ErrorCode> {
    s.with_account(|a| {
        let prefix = vault.map(|v| v.trim().to_ascii_lowercase());
        let mut matching = a.vaults().iter().filter(|v| {
            prefix
                .as_deref()
                .is_none_or(|p| !p.is_empty() && v.id().to_string().starts_with(p))
        });
        let chosen = if prefix.is_some() {
            match (matching.next(), matching.next()) {
                (Some(v), None) if !prefs.allows(v.id()) => {
                    return Ok(Err(ErrorCode::VaultNotAllowed));
                }
                (Some(v), None) if !v.writable() => return Ok(Err(ErrorCode::ReadOnly)),
                (Some(v), None) => v,
                (None, _) => return Ok(Err(ErrorCode::NotFound)),
                (Some(_), Some(_)) => return Ok(Err(ErrorCode::Ambiguous)),
            }
        } else {
            match matching.find(|v| prefs.allows(v.id()) && v.writable()) {
                Some(v) => v,
                None => return Ok(Err(ErrorCode::VaultNotAllowed)),
            }
        };
        Ok(Ok(Target {
            vault: chosen.id(),
            vault_name: chosen.name()?,
            item: None,
            title: title
                .or_else(|| website.and_then(host))
                .unwrap_or_else(|| "Login".to_owned()),
        }))
    })
    .map_err(code)?
}

fn host(website: &str) -> Option<String> {
    let url = url::Url::parse(website)
        .or_else(|_| url::Url::parse(&format!("https://{website}")))
        .ok()?;
    let host = url.host_str()?;
    Some(host.strip_prefix("www.").unwrap_or(host).to_owned())
}

/// The old password goes to the login's password history ([`rs_pass_vault::Vault::put`]).
fn with_password(mut item: Item, password: SecretString, username: Option<&str>) -> Item {
    if let ItemKind::Login(login) = &mut item.kind {
        login.password = Some(SecretText::new(password));
        if login.username.is_none() {
            login.username = username.map(str::to_owned);
        }
    }
    item
}

fn new_login(
    title: &str,
    website: Option<&str>,
    username: Option<&str>,
    password: &SecretString,
    rule: rs_pass_model::UrlRule,
) -> Item {
    let url = website.map(|w| {
        if w.contains("://") {
            w.to_owned()
        } else {
            format!("https://{w}")
        }
    });
    if let Some(item) = url.as_deref().and_then(|url| {
        rs_pass_vault::new_login(
            url,
            username.unwrap_or_default(),
            password.expose_secret(),
            Some(title),
            rule,
        )
    }) {
        return item;
    }
    let now = crate::item_view::now();
    Item {
        id: ItemId::new_random(),
        vault_id: VaultId::new_random(),
        title: title.to_owned(),
        tags: Vec::new(),
        favorite: false,
        notes: None,
        custom: Vec::new(),
        created: now,
        modified: now,
        kind: ItemKind::Login(Login {
            username: username.map(str::to_owned),
            password: Some(SecretText::from(password.expose_secret().to_owned())),
            ..Login::default()
        }),
        deleted_at: None,
        attachments: rs_pass_model::Attachments::default(),
    }
}
