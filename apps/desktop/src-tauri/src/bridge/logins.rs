//! Save-login prompt (`docs/tech/browser-extension.md` § Saving logins): the shared rules of
//! `rs_pass_vault::check_login`, answered over the bridge.

use rs_pass_bridge::{Call, ErrorCode, LoginAction, LoginCheck, LoginSaved, VaultChoice};
use rs_pass_vault::{ActivityAction, ActivitySource, LoginMatch, Vault};

use crate::item_view::{parse_id, parse_vault_id};
use crate::state::Session;

pub fn check(
    s: &Session,
    url: &str,
    username: &str,
    password: &str,
) -> Result<LoginCheck, ErrorCode> {
    if password.is_empty() {
        return Err(ErrorCode::InvalidRequest);
    }
    let empty = |action| LoginCheck {
        action,
        item_id: None,
        vault_id: None,
        revision: None,
        title: None,
        vaults: Vec::new(),
    };
    s.with_account(|a| {
        let vaults = || -> Vec<VaultChoice> {
            a.vaults()
                .iter()
                .filter(|v| v.writable())
                .map(|v| VaultChoice {
                    id: v.id().to_string(),
                    name: v.name().unwrap_or_default(),
                    personal: v.id() == a.personal_id(),
                })
                .collect()
        };
        let (decision, revision) = Vault::review_login(a.vaults(), url, username, password)?;
        Ok(match decision {
            LoginMatch::Stored => empty(LoginAction::None),
            LoginMatch::Update { vault, item, title } => LoginCheck {
                vault_id: Some(vault.to_string()),
                revision,
                item_id: Some(item.to_string()),
                title: Some(title),
                ..empty(LoginAction::Update)
            },
            LoginMatch::New => {
                if let Some(found) = rs_pass_vault::login_elsewhere(a.vaults(), username, password)?
                {
                    LoginCheck {
                        vault_id: Some(found.vault.to_string()),
                        revision: Some(found.revision),
                        item_id: Some(found.item.to_string()),
                        title: Some(found.title),
                        vaults: vaults(),
                        ..empty(LoginAction::AddSite)
                    }
                } else {
                    let vaults = vaults();
                    if vaults.is_empty() {
                        empty(LoginAction::None)
                    } else {
                        LoginCheck {
                            vaults,
                            ..empty(LoginAction::Save)
                        }
                    }
                }
            }
        })
    })
    .map_err(super::handlers::code)
}

pub fn save(s: &Session, call: &Call) -> Result<(LoginSaved, bool), ErrorCode> {
    let Call::LoginSave {
        url,
        username,
        password,
        vault,
        item_id,
        revision,
        add_site,
        save_new,
    } = call
    else {
        return Err(ErrorCode::InvalidRequest);
    };
    let password = password.0.as_str();
    if password.is_empty()
        || item_id.is_some() != revision.is_some()
        || (*add_site && item_id.is_none())
        || (item_id.is_some() && (*save_new || vault.is_none()))
        || (*save_new && vault.is_none())
    {
        return Err(ErrorCode::InvalidRequest);
    }
    let item = item_id
        .as_deref()
        .map(parse_id)
        .transpose()
        .map_err(super::handlers::code)?;
    let vault = vault
        .as_deref()
        .map(parse_vault_id)
        .transpose()
        .map_err(super::handlers::code)?;
    let selection = item.zip(revision.as_deref());
    s.with_account(|a| {
        let target = vault.unwrap_or_else(|| a.personal_id());
        let missing = crate::error::ErrorCode::NotFound;
        if a.vault(target).is_none() {
            return Err(missing.into());
        }
        let (id, changed) = if !*save_new && (*add_site || selection.is_none()) {
            Vault::save_or_add_login_site(
                a.vaults_mut(),
                target,
                url,
                username,
                password,
                selection,
            )?
        } else {
            Vault::save_submitted_login(
                a.vaults_mut(),
                target,
                url,
                username,
                password,
                None,
                selection,
            )?
        };
        if changed {
            let action = if selection.is_some() {
                ActivityAction::Edited
            } else {
                ActivityAction::Created
            };
            a.vault(target)
                .ok_or(missing)?
                .record_activity(action, ActivitySource::Browser, id);
        }
        Ok((LoginSaved { id: id.to_string() }, changed))
    })
    .map_err(super::handlers::login_code)
}
