//! Extension `suggest`/`search` lists and `fill`, the one answer that returns secrets.

use rs_pass_autofill::MatchKind;
use rs_pass_bridge::{
    Credentials, CustomHotp, CustomHotpSource, ErrorCode, Match, SearchResult, SuggestResult,
    Suggestion,
};
use rs_pass_model::{IndexTier, Item, ItemKind, ItemType};
use rs_pass_vault::{Scope, Vault};
use secrecy::ExposeSecret;
use zeroize::Zeroizing;

use super::code;
use crate::commands::items::unix_now;
use crate::item_view::{parse_id, parse_vault_id};
use crate::state::Session;

/// Cap for `suggest` and `search` results; only these are decrypted (`has_password`,
/// `has_totp`, `has_hotp`, custom HOTP selectors).
const MAX_RESULTS: usize = 50;

pub(super) fn suggest(s: &Session, url: &str) -> Result<SuggestResult, ErrorCode> {
    if !s.is_unlocked() {
        let items = s
            .with_locked_indexes(|vaults| {
                let mut ranked: Vec<_> = vaults.iter().flat_map(|v| v.rank(url)).collect();
                ranked.sort_by_key(|(tier, kind)| (*kind, !tier.favorite));
                Ok(ranked
                    .into_iter()
                    .filter(|(tier, _)| tier.item_type == ItemType::Login)
                    .take(MAX_RESULTS)
                    .map(|(tier, kind)| metadata(tier, Some(kind), false, false, false))
                    .collect())
            })
            .map_err(code)?;
        return Ok(SuggestResult {
            unlocked: false,
            items,
        });
    }
    // Ranked over all vaults of the account together: stable sort keeps vault, then title order.
    let items = s
        .with_account(|a| {
            let vaults = a.vaults();
            let mut ranked: Vec<_> = vaults
                .iter()
                .flat_map(|v| {
                    v.rank(url)
                        .into_iter()
                        .map(move |(tier, kind)| (v, tier, kind))
                })
                .collect();
            ranked.sort_by_key(|(_, tier, kind)| (*kind, !tier.favorite));
            Ok(ranked
                .into_iter()
                .filter(|(_, tier, _)| tier.item_type == ItemType::Login)
                .take(MAX_RESULTS)
                .filter_map(|(v, tier, kind)| suggestion(v, tier, Some(kind)))
                .collect())
        })
        .map_err(code)?;
    Ok(SuggestResult {
        unlocked: true,
        items,
    })
}

/// `url`: the popup's page; hits matching it carry their match kind.
pub(super) fn search(
    s: &Session,
    query: &str,
    url: Option<&str>,
) -> Result<SearchResult, ErrorCode> {
    if !s.is_unlocked() {
        let items = s
            .with_locked_indexes(|vaults| {
                Ok(vaults
                    .iter()
                    .flat_map(|v| v.search(query, Scope::Active))
                    .filter(|tier| tier.item_type == ItemType::Login)
                    .take(MAX_RESULTS)
                    .map(|tier| {
                        metadata(
                            &tier,
                            url.and_then(|u| best_match(u, &tier)),
                            false,
                            false,
                            false,
                        )
                    })
                    .collect())
            })
            .map_err(code)?;
        return Ok(SearchResult { items });
    }
    let items = s
        .with_account(|a| {
            let mut out = Vec::new();
            for v in a.vaults() {
                let room = MAX_RESULTS - out.len();
                if room == 0 {
                    break;
                }
                let hits = v.search(query, Scope::Active)?;
                out.extend(
                    hits.iter().take(room).filter_map(|tier| {
                        suggestion(v, tier, url.and_then(|u| best_match(u, tier)))
                    }),
                );
            }
            Ok(out)
        })
        .map_err(code)?;
    Ok(SearchResult { items })
}

fn best_match(url: &str, tier: &IndexTier) -> Option<MatchKind> {
    if tier.deleted_at.is_some() {
        return None;
    }
    tier.urls
        .iter()
        .filter_map(|u| rs_pass_autofill::match_url(url, u))
        .min()
}

/// Decrypt only the returned items to determine actions; never include secret values.
fn suggestion(v: &Vault, tier: &IndexTier, kind: Option<MatchKind>) -> Option<Suggestion> {
    let current = v.current_revision(tier.id).ok()?;
    let item = &current.item;
    if item.deleted_at.is_some() || item.title != tier.title {
        return None;
    }
    if let ItemKind::Login(login) = &item.kind
        && (login.username != tier.username || login.urls != tier.urls)
    {
        return None;
    }
    let (_, password, totp) = login_parts(item);
    let source = match &item.kind {
        ItemKind::Totp(otp) => Some(&otp.uri),
        _ => totp,
    };
    let writable = v.writable();
    let mut row = metadata(
        tier,
        kind.filter(|_| tier.item_type == ItemType::Login),
        password.is_some(),
        totp.is_some_and(|uri| !matches!(rs_pass_otp::is_hotp(uri), Ok(true))),
        writable && source.is_some_and(|uri| matches!(rs_pass_otp::is_hotp(uri), Ok(true))),
    );
    if matches!(item.kind, ItemKind::Login(_)) {
        row.vault = Some(v.id().to_string());
        row.revision = Some(Vault::login_revision(&current));
    }
    if writable {
        row.custom_hotps = item
            .custom
            .iter()
            .filter_map(|field| {
                let source = crate::item_view::custom_hotp_source(item, field)?;
                let source = match source {
                    crate::item_view::CustomHotpSource::Id(id) => CustomHotpSource::Id(id),
                    crate::item_view::CustomHotpSource::Label(label) => {
                        CustomHotpSource::Label(label)
                    }
                };
                Some(CustomHotp {
                    label: field.label.clone(),
                    source,
                })
            })
            .collect();
    }
    Some(row)
}

fn metadata(
    tier: &IndexTier,
    kind: Option<MatchKind>,
    has_password: bool,
    has_time_code: bool,
    has_counter_code: bool,
) -> Suggestion {
    Suggestion {
        id: tier.id.to_string(),
        vault: None,
        revision: None,
        title: tier.title.clone(),
        username: tier.username.clone().filter(|u| !u.is_empty()),
        kind: crate::item_view::kind_name(tier.item_type),
        has_password,
        has_totp: has_time_code,
        has_hotp: has_counter_code,
        custom_hotps: Vec::new(),
        matched: kind.map(|k| match k {
            MatchKind::Exact => Match::Exact,
            // No wire variant of its own yet (extension protocol unchanged): closest is host.
            MatchKind::StartsWith | MatchKind::Host => Match::Host,
            MatchKind::Domain => Match::Domain,
            MatchKind::Regex => Match::Regex,
        }),
    }
}

/// Username, password and TOTP source of a login; other kinds have none.
fn login_parts(
    item: &Item,
) -> (
    Option<&str>,
    Option<&str>,
    Option<&rs_pass_model::SecretText>,
) {
    match &item.kind {
        ItemKind::Login(l) => (
            l.username.as_deref().filter(|u| !u.is_empty()),
            l.password
                .as_ref()
                .map(rs_pass_model::SecretText::expose)
                .filter(|p| !p.is_empty()),
            l.totp.as_ref().filter(|t| !t.expose().is_empty()),
        ),
        _ => (None, None, None),
    }
}

pub(super) fn fill(
    s: &Session,
    id: &str,
    url: &str,
    vault: Option<&str>,
    revision: Option<&str>,
    add_site: bool,
) -> Result<(Credentials, bool), ErrorCode> {
    let id = parse_id(id).map_err(code)?;
    let target = vault.map(parse_vault_id).transpose().map_err(code)?;
    let (credentials, changed) = s
        .with_account(|a| {
            let v = match target {
                Some(target) => a.vault(target),
                None => a.holding(id),
            }
            .ok_or(crate::error::ErrorCode::NotFound)?;
            if add_site {
                let revision = revision
                    .filter(|_| target.is_some())
                    .ok_or(crate::error::ErrorCode::NotFound)?;
                return Ok(v.add_login_site_at(id, url, revision, |item| {
                    prepare_credentials(item, url)
                })?);
            }
            let current = v.current_revision(id)?;
            if revision.is_some_and(|r| r != Vault::login_revision(&current)) {
                return Err(crate::error::ErrorCode::NotFound.into());
            }
            Ok((prepare_credentials(&current.item, url)?, false))
        })
        .map_err(super::login_code)?;
    crate::commands::items::record_use(
        s,
        id,
        rs_pass_vault::ActivityAction::Filled,
        rs_pass_vault::ActivitySource::Browser,
    );
    crate::commands::items::mark_used(s, id);
    Ok((credentials, changed))
}

/// Shared URL and passive OTP policy; caller owns the session-generation lock.
pub(in crate::bridge) fn credentials(item: &Item, url: &str) -> Result<Credentials, ErrorCode> {
    prepare_credentials(item, url).map_err(|e| match e {
        rs_pass_vault::Error::UrlMismatch => ErrorCode::UrlMismatch,
        _ => ErrorCode::Internal,
    })
}

fn prepare_credentials(item: &Item, url: &str) -> rs_pass_vault::Result<Credentials> {
    let matches = match &item.kind {
        ItemKind::Login(l) => {
            item.deleted_at.is_none()
                && l.urls
                    .iter()
                    .any(|u| rs_pass_autofill::match_url(url, u).is_some())
        }
        _ => false,
    };
    if !matches {
        return Err(rs_pass_vault::Error::UrlMismatch);
    }
    let (username, password, totp) = login_parts(item);
    let totp = match totp
        .map(|uri| rs_pass_otp::code(uri, unix_now()))
        .transpose()
    {
        Ok(code) => code.map(|c| Zeroizing::new(c.value.expose_secret().to_owned())),
        Err(rs_pass_otp::Error::HotpRequiresConsumption) => None,
        Err(error) => return Err(error.into()),
    };
    Ok(Credentials {
        username: username.map(str::to_owned),
        password: password.map(|p| Zeroizing::new(p.to_owned())),
        totp,
    })
}
