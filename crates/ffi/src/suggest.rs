//! Mobile suggestions. The locked view uses index tiers only.

use rs_pass_autofill::{MatchKind, rank, rank_app, rp_id_valid_for};
use rs_pass_model::{IndexTier, ItemKind, ItemType, UrlRule, VaultId};
use rs_pass_vault::{Scope, Vault};

use crate::Result;

/// What the OS asks credentials for.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Enum)]
pub enum Target {
    /// Web page or RP origin URL (browser, `WebView`, passkey request).
    Web { url: String },
    /// Android app by package name; matches item URL `androidapp://<package>`.
    App { package: String },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum CredentialKind {
    Password,
    Passkey,
    /// Login with a TOTP (`UnlockedAccount::one_time_code_suggestions`).
    OneTimeCode,
    /// Login with an HOTP; requires a separate explicit consuming action.
    CounterCode,
    /// A username field only, never a password credential.
    Username,
}

/// One fillable entry. `rp_id` and `credential_id` are empty for passwords.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct Suggestion {
    pub vault_id: String,
    pub item_id: String,
    pub title: String,
    /// Unlocked display only. For equal labels the provider also has both IDs.
    pub vault_name: Option<String>,
    /// Host or app package, never the entire login URL. Unlocked only.
    pub site: Option<String>,
    pub username: String,
    pub kind: CredentialKind,
    pub rp_id: String,
    pub credential_id: Vec<u8>,
    /// Present only in the unlocked manual counter-code picker.
    pub counter_field: Option<crate::ProviderCounterField>,
}

/// Login host, code domain or passkey RP ID. Only an unlocked refresh
/// can supply a passkey user handle.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct Identity {
    pub vault_id: String,
    pub item_id: String,
    pub kind: CredentialKind,
    pub service: String,
    pub username: String,
    pub credential_id: Vec<u8>,
    pub user_handle: Vec<u8>,
}

/// Ranked logins of one vault for `target`: match kind and favorite decide order across vaults.
pub(crate) struct Ranked {
    pub(crate) kind: MatchKind,
    pub(crate) favorite: bool,
    pub(crate) entry: Suggestion,
}

/// Locked metadata cannot establish that a login holding keys also has a password.
/// Mixed credentials are resolved after unlock without adding a flag to the index.
fn locked_password(t: &IndexTier) -> bool {
    t.item_type == ItemType::Login && t.passkeys.is_empty()
}

/// Locked candidates with the logins already ranked for `target` (prepared URLs of a locked view).
pub(crate) fn suggest_ranked<'a>(
    vault: VaultId,
    ranked: Vec<(&IndexTier, MatchKind)>,
    tiers: impl IntoIterator<Item = &'a IndexTier>,
    target: &Target,
) -> Vec<Ranked> {
    let mut out: Vec<Ranked> = ranked
        .into_iter()
        .filter(|(t, _)| locked_password(t))
        .map(|(t, kind)| Ranked {
            kind,
            favorite: t.favorite,
            entry: password(vault, t),
        })
        .collect();
    if let Target::Web { url } = target
        && let Ok(origin) = rs_pass_passkey::origin_of(url)
    {
        for t in tiers.into_iter().filter(|t| t.item_type == ItemType::Login) {
            for entry in passkeys(vault, t).filter(|p| rp_id_valid_for(origin.host(), &p.rp_id)) {
                out.push(Ranked {
                    kind: MatchKind::Exact,
                    favorite: t.favorite,
                    entry,
                });
            }
        }
    }
    out
}

pub(crate) fn ranked<'a>(
    tiers: &'a [IndexTier],
    target: &Target,
) -> Vec<(&'a IndexTier, MatchKind)> {
    match target {
        Target::Web { url } => rank(url, tiers),
        Target::App { package } => rank_app(package, tiers),
    }
}

/// Whether the login `tier` matches `target` by the same ranking as the provider list.
pub(crate) fn matches(tier: &IndexTier, target: &Target) -> bool {
    tier.item_type == ItemType::Login && !ranked(std::slice::from_ref(tier), target).is_empty()
}

/// Order across vaults: match kind, then favorites; stable otherwise.
pub(crate) fn finish(mut all: Vec<Ranked>) -> Vec<Suggestion> {
    all.sort_by_key(|r| (r.kind, !r.favorite));
    all.into_iter().map(|r| r.entry).collect()
}

/// Search hits as entries: the password entry and every passkey of each login.
pub(crate) fn entries(vault: VaultId, tiers: &[IndexTier]) -> Vec<Suggestion> {
    let mut out = Vec::new();
    for t in tiers.iter().filter(|t| t.item_type == ItemType::Login) {
        if locked_password(t) {
            out.push(password(vault, t));
        }
        out.extend(passkeys(vault, t));
    }
    out
}

/// Every login host + username and every passkey of the vault.
pub(crate) fn identities(vault: VaultId, tiers: &[IndexTier]) -> Vec<Identity> {
    let mut out = Vec::new();
    for t in tiers.iter().filter(|t| t.item_type == ItemType::Login) {
        let mut hosts: Vec<String> = Vec::new();
        if locked_password(t) {
            hosts = t
                .urls
                .iter()
                .filter_map(Vault::password_identity_host)
                .collect();
            hosts.sort();
            hosts.dedup();
        }
        let username = t.username.clone().unwrap_or_default();
        out.extend(hosts.into_iter().map(|service| Identity {
            vault_id: vault.to_string(),
            item_id: t.id.to_string(),
            kind: CredentialKind::Password,
            service,
            username: username.clone(),
            credential_id: Vec::new(),
            user_handle: Vec::new(),
        }));
        out.extend(passkeys(vault, t).map(|p| Identity {
            vault_id: p.vault_id,
            item_id: p.item_id,
            kind: CredentialKind::Passkey,
            service: p.rp_id,
            username: p.username,
            credential_id: p.credential_id,
            user_handle: Vec::new(),
        }));
    }
    out
}

fn has_password(login: &rs_pass_model::Login) -> bool {
    login
        .password
        .as_ref()
        .is_some_and(|p| !p.expose().is_empty())
}

impl Suggestion {
    pub(crate) fn describe(&mut self, name: &str, tier: &IndexTier) {
        self.vault_name = Some(name.to_owned());
        self.site = if self.kind == CredentialKind::Passkey {
            Some(self.rp_id.clone())
        } else {
            tier.urls
                .iter()
                .filter(|u| !matches!(u.rule, UrlRule::Regex | UrlRule::Never))
                .find_map(|u| {
                    Vault::password_identity_host(u).or_else(|| {
                        u.url
                            .strip_prefix("androidapp://")
                            .filter(|s| {
                                s.bytes()
                                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.'))
                            })
                            .map(str::to_owned)
                    })
                })
        };
    }
}

pub(crate) fn password_row(
    vault: &Vault,
    name: &str,
    tier: &IndexTier,
) -> Result<Option<Suggestion>> {
    if tier.item_type != ItemType::Login {
        return Ok(None);
    }
    let item = match vault.get(tier.id) {
        Err(rs_pass_vault::Error::NotFound(_)) => return Ok(None),
        result => result?,
    };
    if !matches!(&item.kind, ItemKind::Login(l) if has_password(l)) || item.index_tier() != *tier {
        return Ok(None);
    }
    let mut entry = password(vault.id(), tier);
    entry.describe(name, tier);
    Ok(Some(entry))
}

pub(crate) fn search(vault: &Vault, query: &str) -> Result<Vec<Suggestion>> {
    let name = vault.name()?;
    let mut out = Vec::new();
    for tier in vault.search(query, Scope::Active)? {
        out.extend(password_row(vault, &name, &tier)?);
        out.extend(passkeys(vault.id(), &tier).map(|mut p| {
            p.describe(&name, &tier);
            p
        }));
    }
    Ok(out)
}

pub(crate) fn unlocked(vault: &Vault, target: &Target, names: bool) -> Result<Vec<Ranked>> {
    let name = vault.name()?;
    let tiers = vault.list(Scope::Active)?;
    let mut out = Vec::new();
    for (t, kind) in ranked(&tiers, target) {
        let entry = if names {
            if t.item_type != ItemType::Login || t.username.as_deref().is_none_or(str::is_empty) {
                continue;
            }
            let mut row = password(vault.id(), t);
            row.kind = CredentialKind::Username;
            row.describe(&name, t);
            row
        } else if let Some(row) = password_row(vault, &name, t)? {
            row
        } else {
            continue;
        };
        out.push(Ranked {
            kind,
            favorite: t.favorite,
            entry,
        });
    }
    if !names {
        let mut keys = suggest_ranked(vault.id(), Vec::new(), &tiers, target);
        for key in &mut keys {
            key.entry.vault_name = Some(name.clone());
            key.entry.site = Some(key.entry.rp_id.clone());
        }
        out.extend(keys);
    }
    Ok(out)
}

pub(crate) fn password(vault: VaultId, tier: &IndexTier) -> Suggestion {
    Suggestion {
        vault_id: vault.to_string(),
        item_id: tier.id.to_string(),
        title: tier.title.clone(),
        vault_name: None,
        site: None,
        username: tier.username.clone().unwrap_or_default(),
        kind: CredentialKind::Password,
        rp_id: String::new(),
        credential_id: Vec::new(),
        counter_field: None,
    }
}

fn passkeys(vault: VaultId, tier: &IndexTier) -> impl Iterator<Item = Suggestion> + '_ {
    tier.passkeys.iter().map(move |p| Suggestion {
        vault_id: vault.to_string(),
        item_id: tier.id.to_string(),
        title: tier.title.clone(),
        vault_name: None,
        site: None,
        username: p.user_name.clone(),
        kind: CredentialKind::Passkey,
        rp_id: p.rp_id.clone(),
        credential_id: p.credential_id.clone(),
        counter_field: None,
    })
}
