//! `passkey_list` / `passkey_create` / `passkey_get` (`docs/tech/browser-extension.md` §
//! Passkeys). `WebAuthn` client and authenticator run here; the extension only shows prompts.

use base64ct::{Base64UrlUnpadded, Encoding};
use rs_pass_bridge::{ErrorCode, PasskeyAccount, PasskeyListResult, PasskeyResult};
use rs_pass_model::{Item, ItemId, ItemKind, Login, Passkey, UrlMatch, UrlRule};
use rs_pass_passkey::{Error as PasskeyError, Origin};
use rs_pass_vault::{Scope, Vault};
use serde_json::Value;

use crate::item_view::now;
use crate::state::{Account, Session};

type Answer<T> = Result<T, ErrorCode>;

fn passkey_error(error: &PasskeyError) -> ErrorCode {
    tracing::warn!(%error, "passkey ceremony failed");
    match error {
        PasskeyError::InsecureOrigin | PasskeyError::UrlMismatch => ErrorCode::UrlMismatch,
        PasskeyError::Exists => ErrorCode::PasskeyExists,
        PasskeyError::NotFound => ErrorCode::NotFound,
        _ => ErrorCode::InvalidRequest,
    }
}

fn vault_error(error: &rs_pass_vault::Error) -> ErrorCode {
    let cause =
        rs_pass_diagnostics::Cause::of(error).unwrap_or(rs_pass_diagnostics::Cause::new("VAULT"));
    tracing::warn!(%cause, "passkey vault step failed");
    match error {
        rs_pass_vault::Error::NotFound(_) => ErrorCode::NotFound,
        rs_pass_vault::Error::UrlMismatch => ErrorCode::UrlMismatch,
        rs_pass_vault::Error::ReadOnly => ErrorCode::ReadOnly,
        _ => ErrorCode::Internal,
    }
}

fn unlocked<T>(s: &Session, f: impl FnOnce(&mut Account) -> Answer<T>) -> Answer<T> {
    let mut out = Err(ErrorCode::Locked);
    let _ = s.with_account(|a| {
        out = f(a);
        Ok(())
    });
    out
}

fn options_text(options: &Value) -> Answer<String> {
    if !options.is_object() {
        return Err(ErrorCode::InvalidRequest);
    }
    serde_json::to_string(options).map_err(|_| ErrorCode::InvalidRequest)
}

fn response(json: &str) -> Answer<PasskeyResult> {
    let credential = serde_json::from_str(json).map_err(|_| ErrorCode::Internal)?;
    Ok(PasskeyResult { credential })
}

/// Active logins whose index tier lists a passkey for `rp_id`.
fn holders(v: &Vault, rp_id: &str) -> Answer<Vec<ItemId>> {
    let tiers = v.list(Scope::Active).map_err(|e| vault_error(&e))?;
    Ok(tiers
        .iter()
        .filter(|t| t.passkeys.iter().any(|p| p.rp_id == rp_id))
        .map(|t| t.id)
        .collect())
}

pub fn list(s: &Session, rp_id: &str, url: &str) -> Answer<PasskeyListResult> {
    let origin = rs_pass_passkey::origin_of(url).map_err(|e| passkey_error(&e))?;
    rs_pass_passkey::check_rp_id(&origin, rp_id).map_err(|e| passkey_error(&e))?;
    unlocked(s, |a| {
        let mut items = Vec::new();
        for v in a.vaults() {
            let tiers = v.list(Scope::Active).map_err(|e| vault_error(&e))?;
            items.extend(tiers.iter().flat_map(|t| {
                t.passkeys
                    .iter()
                    .filter(|p| p.rp_id == rp_id)
                    .map(|p| PasskeyAccount {
                        id: t.id.to_string(),
                        credential_id: Base64UrlUnpadded::encode_string(&p.credential_id),
                        user_name: p.user_name.clone(),
                        user_display_name: p.user_display_name.clone(),
                    })
            }));
        }
        Ok(PasskeyListResult { items })
    })
}

fn ceremony_origin(url: &str, top_origin: Option<&str>) -> Answer<rs_pass_passkey::Origin> {
    let origin = rs_pass_passkey::origin_of(url).map_err(|e| passkey_error(&e))?;
    match top_origin {
        Some(top) => origin.with_top_origin(top).map_err(|e| passkey_error(&e)),
        None => Ok(origin),
    }
}

pub fn create(
    s: &Session,
    options: &Value,
    item_id: Option<&str>,
    url: &str,
    top_origin: Option<&str>,
) -> Answer<PasskeyResult> {
    let origin = ceremony_origin(url, top_origin)?;
    let text = options_text(options)?;
    let rp_id = rs_pass_passkey::rp_id_for(&origin, &text).map_err(|e| passkey_error(&e))?;
    let item_id: Option<ItemId> = item_id
        .map(|id| id.parse().map_err(|_| ErrorCode::InvalidRequest))
        .transpose()?;
    unlocked(s, |a| {
        let mut existing = Vec::new();
        for v in a.vaults() {
            for id in holders(v, &rp_id)? {
                existing.extend(logins_passkeys(&v.get(id).map_err(|e| vault_error(&e))?));
            }
        }
        let exclude: Vec<&Passkey> = existing.iter().filter(|p| p.rp_id == rp_id).collect();
        let (passkey, json) = rs_pass_passkey::create(&origin, &text, &exclude, true, now())
            .map_err(|e| passkey_error(&e))?;
        if let Some(id) = item_id {
            let v = a.holding(id).ok_or(ErrorCode::NotFound)?;
            v.edit_current(id, |item, _, _| {
                let ItemKind::Login(login) = &mut item.kind else {
                    return Err(rs_pass_vault::Error::NotFound(id));
                };
                if !login
                    .urls
                    .iter()
                    .any(|u| rs_pass_autofill::match_url(url, u).is_some())
                {
                    return Err(rs_pass_vault::Error::UrlMismatch);
                }
                let user = login.username.as_deref().unwrap_or_default().trim();
                if user.is_empty() {
                    login.username = Some(passkey.user_name.clone());
                } else if user.to_lowercase() != passkey.user_name.trim().to_lowercase() {
                    return Err(rs_pass_vault::Error::NotFound(id));
                }
                login.passkeys.push(passkey);
                Ok(Some(()))
            })
            .map_err(|e| vault_error(&e))?;
        } else {
            let v = a.vault(a.personal_id()).ok_or(ErrorCode::NotFound)?;
            v.put(new_login(v, &rp_id, &origin, passkey))
                .map_err(|e| vault_error(&e))?;
        }
        response(&json)
    })
}

pub fn get(
    s: &Session,
    options: &Value,
    credential_id: &str,
    url: &str,
    top_origin: Option<&str>,
) -> Answer<PasskeyResult> {
    let origin = ceremony_origin(url, top_origin)?;
    let text = options_text(options)?;
    let wanted =
        Base64UrlUnpadded::decode_vec(credential_id).map_err(|_| ErrorCode::InvalidRequest)?;
    let rp_id = rs_pass_passkey::rp_id_for(&origin, &text).map_err(|e| passkey_error(&e))?;
    unlocked(s, |a| {
        // Signing changes nothing stored: the counter stays as it is (`crates/passkey`).
        for v in a.vaults() {
            for id in holders(v, &rp_id)? {
                let item = v.get(id).map_err(|e| vault_error(&e))?;
                let ItemKind::Login(login) = &item.kind else {
                    continue;
                };
                let Some(passkey) = login.passkeys.iter().find(|p| p.credential_id == wanted)
                else {
                    continue;
                };
                let json = rs_pass_passkey::get(&origin, &text, passkey, true)
                    .map_err(|e| passkey_error(&e))?;
                let signed = response(&json)?;
                v.record_activity(
                    rs_pass_vault::ActivityAction::Filled,
                    rs_pass_vault::ActivitySource::Browser,
                    id,
                );
                return Ok(signed);
            }
        }
        Err(ErrorCode::NotFound)
    })
}

fn logins_passkeys(item: &Item) -> Vec<Passkey> {
    match &item.kind {
        ItemKind::Login(l) => l.passkeys.clone(),
        _ => Vec::new(),
    }
}

fn new_login(v: &Vault, rp_id: &str, origin: &Origin, passkey: Passkey) -> Item {
    let created = now();
    Item {
        id: ItemId::new_random(),
        vault_id: v.id(),
        title: rp_id.to_owned(),
        tags: Vec::new(),
        favorite: false,
        notes: None,
        custom: Vec::new(),
        created,
        modified: created,
        kind: ItemKind::Login(Login {
            urls: vec![UrlMatch {
                url: origin.as_str().to_owned(),
                rule: UrlRule::Domain,
            }],
            username: Some(passkey.user_name.clone()),
            passkeys: vec![passkey],
            ..Login::default()
        }),
        deleted_at: None,
        attachments: rs_pass_model::Attachments::default(),
    }
}
