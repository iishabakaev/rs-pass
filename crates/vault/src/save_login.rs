//! Logins submitted on a website (`docs/tech/browser-extension.md` § Saving logins): save a
//! new one or update the password of a stored one. The rules of the desktop bridge and the
//! mobile autofill providers.

use rs_pass_autofill::{MatchKind, match_url, matches_password_update, rank_app};
use rs_pass_model::{
    Item, ItemId, ItemKind, ItemType, Login, SecretText, UrlMatch, UrlRule, VaultId,
};

use crate::record::SignedRecord;
use crate::{Error, Result, Revision, Scope, Vault};

mod confirmation;

/// A login of another site holding the submitted username and password ([`login_elsewhere`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoginElsewhere {
    pub vault: VaultId,
    pub item: ItemId,
    pub title: String,
    pub revision: String,
}

/// For a login [`check_login`] calls [`LoginMatch::New`]: the first live login in a writable
/// vault with the same username (trimmed, ASCII case-insensitive, not empty) and the same
/// password, whatever its site. The prompt then offers to add the site to it instead of a
/// duplicate. Only those logins are decrypted.
///
/// # Errors
/// Storage and crypto errors.
pub fn login_elsewhere(
    vaults: &[Vault],
    username: &str,
    password: &str,
) -> Result<Option<LoginElsewhere>> {
    elsewhere(vaults.iter(), username, password)
}

fn elsewhere<'a>(
    vaults: impl Iterator<Item = &'a Vault>,
    username: &str,
    password: &str,
) -> Result<Option<LoginElsewhere>> {
    let username = username.trim();
    if username.is_empty() || password.is_empty() {
        return Ok(None);
    }
    for vault in vaults.filter(|v| v.writable()) {
        let (index, latest) = vault.snapshot()?;
        for tier in index.tiers(Scope::Active) {
            let same_user = tier.item_type == ItemType::Login
                && matches_username(tier.username.as_deref(), username);
            if !same_user {
                continue;
            }
            let record = selected(&latest, tier.id)?;
            let item = record.open_item(&vault.keys, tier)?;
            if password_of(&item) == Some(password) {
                return Ok(Some(LoginElsewhere {
                    vault: vault.id(),
                    item: item.id,
                    title: item.title,
                    revision: marker(record),
                }));
            }
        }
    }
    Ok(None)
}

/// What a submitted login means for the vaults ([`check_login`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LoginMatch {
    /// Already stored with this password, or found only in vaults this account cannot write.
    Stored,
    /// Stored with another password in a writable vault: update that login.
    Update {
        vault: VaultId,
        item: ItemId,
        title: String,
    },
    /// No login for this site and username: save a new one.
    New,
}

/// Compare ranked logins with the same username (trimmed, ASCII case-insensitive).
/// Any matching password counts as [`LoginMatch::Stored`], even across subdomains.
/// Otherwise offer the first eligible update in a writable vault. If only read-only
/// vaults qualify, return [`LoginMatch::Stored`]. If none qualify, return [`LoginMatch::New`].
///
/// # Errors
/// [`Error::Format`] for an empty password; storage and crypto errors.
pub fn check_login(
    vaults: &[Vault],
    url: &str,
    username: &str,
    password: &str,
) -> Result<LoginMatch> {
    Vault::review_login(vaults, url, username, password).map(|(action, _)| action)
}

enum Decision {
    Stored(ItemId),
    ReadOnly,
    Update(LoginElsewhere),
    New,
}

fn selected(records: &[SignedRecord], id: ItemId) -> Result<&SignedRecord> {
    records
        .iter()
        .find(|r| r.record.id == id)
        .ok_or(Error::NotFound(id))
}

fn marker(record: &SignedRecord) -> String {
    let r = &record.record;
    format!("{}.{}@{}", r.hlc.wall_ms(), r.hlc.counter(), r.device)
}

fn decide<'a>(
    vaults: impl IntoIterator<Item = &'a Vault>,
    url: &str,
    username: &str,
    password: &str,
) -> Result<Decision> {
    if password.is_empty() {
        return Err(Error::Format);
    }
    let mut decision = Decision::New;
    for vault in vaults {
        let (index, latest) = vault.snapshot()?;
        let ranked = match app_package(url) {
            Some(package) => rank_app(package, index.tiers(Scope::Active)),
            None => index.rank(url),
        };
        for (tier, kind) in ranked {
            if tier.item_type != ItemType::Login
                || !matches_username(tier.username.as_deref(), username)
            {
                continue;
            }
            let record = selected(&latest, tier.id)?;
            let item = record.open_item(&vault.keys, tier)?;
            if password_of(&item) == Some(password) {
                return Ok(Decision::Stored(item.id));
            }
            if matches!(decision, Decision::Update(_))
                || (kind == MatchKind::Domain && !matches_password_update(url, &tier.urls))
            {
                continue;
            }
            decision = if vault.writable() {
                Decision::Update(LoginElsewhere {
                    vault: vault.id(),
                    item: item.id,
                    title: item.title,
                    revision: marker(record),
                })
            } else {
                Decision::ReadOnly
            };
        }
    }
    Ok(decision)
}

const APP_SCHEME: &str = "androidapp://";

/// Package of an `androidapp://<package>` URL (scheme case-insensitive).
fn app_package(url: &str) -> Option<&str> {
    let url = url.trim();
    url.get(..APP_SCHEME.len())
        .filter(|s| s.eq_ignore_ascii_case(APP_SCHEME))
        .and_then(|_| url.get(APP_SCHEME.len()..))
        .filter(|p| !p.is_empty())
}

fn matches_username(stored: Option<&str>, submitted: &str) -> bool {
    stored
        .unwrap_or_default()
        .trim()
        .eq_ignore_ascii_case(submitted.trim())
}

fn password_of(item: &Item) -> Option<&str> {
    match &item.kind {
        ItemKind::Login(l) => l.password.as_ref().map(SecretText::expose),
        _ => None,
    }
}

/// New login for the site of `url`: titled `title` or the host without `www.`, URL = the
/// origin (including path for Exact) with `rule` (the target vault's [`Vault::default_url_rule`]); for
/// `androidapp://<package>` that URL itself (exact package), titled by the package. `None`
/// for a URL without a host. Its vault id is set by [`Vault::put`].
#[must_use]
pub fn new_login(
    url: &str,
    username: &str,
    password: &str,
    title: Option<&str>,
    rule: UrlRule,
) -> Option<Item> {
    let (item_url, rule, fallback) = if let Some(package) = app_package(url) {
        (
            format!("{APP_SCHEME}{package}"),
            UrlRule::Exact,
            package.to_owned(),
        )
    } else {
        let parsed = url::Url::parse(url).ok()?;
        let host = parsed.host_str()?;
        (
            automatic_url(url, &parsed, rule)?,
            rule,
            host.strip_prefix("www.").unwrap_or(host).to_owned(),
        )
    };
    let title = title
        .map(str::trim)
        .filter(|t| !t.is_empty())
        .map_or(fallback, str::to_owned);
    let created = crate::session::now();
    Some(Item {
        id: ItemId::new_random(),
        vault_id: VaultId::new_random(),
        title,
        tags: Vec::new(),
        favorite: false,
        notes: None,
        custom: Vec::new(),
        created,
        modified: created,
        kind: ItemKind::Login(Login {
            urls: vec![UrlMatch {
                url: item_url,
                rule,
            }],
            username: Some(username.trim().to_owned()).filter(|u| !u.is_empty()),
            password: Some(SecretText::from(password.to_owned())),
            ..Login::default()
        }),
        deleted_at: None,
        attachments: rs_pass_model::Attachments::default(),
    })
}

fn automatic_url(page: &str, parsed: &url::Url, rule: UrlRule) -> Option<String> {
    if !matches!(parsed.scheme(), "http" | "https") || parsed.host_str().is_none() {
        return None;
    }
    let mut site = UrlMatch {
        rule,
        url: parsed.origin().ascii_serialization(),
    };
    match rule {
        UrlRule::Regex => return None,
        UrlRule::Never => return Some(site.url),
        UrlRule::Exact => site.url.push_str(parsed.path()),
        _ => {}
    }
    match_url(page, &site).map(|_| site.url)
}

impl Vault {
    /// This account may currently write here, including travel and archive checks.
    #[must_use]
    pub fn writable(&self) -> bool {
        self.check_writable().is_ok()
    }

    /// Check the submitted pair and return a non-secret revision for Update only.
    ///
    /// # Errors
    /// As for [`check_login`].
    pub fn review_login(
        vaults: &[Self],
        url: &str,
        username: &str,
        password: &str,
    ) -> Result<(LoginMatch, Option<String>)> {
        Ok(match decide(vaults, url, username, password)? {
            Decision::Stored(_) | Decision::ReadOnly => (LoginMatch::Stored, None),
            Decision::New => (LoginMatch::New, None),
            Decision::Update(found) => (
                LoginMatch::Update {
                    vault: found.vault,
                    item: found.item,
                    title: found.title,
                },
                Some(found.revision),
            ),
        })
    }

    /// Identifier of the exact signed login revision shown to the user.
    #[must_use]
    pub fn login_revision(revision: &Revision) -> String {
        format!(
            "{}.{}@{}",
            revision.hlc.wall_ms(),
            revision.hlc.counter(),
            revision.device
        )
    }
}
