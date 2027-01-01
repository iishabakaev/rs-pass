//! Health report over decrypted items (`docs/product/health.md`). Pure, except the opt-in
//! HIBP client behind feature `hibp`.

mod age;
mod breach;
mod cards;
mod insecure;
mod operation_log;
mod passkey_upgrade;
mod reuse;
mod two_factor;
mod weak;

use std::collections::HashMap;

use rs_pass_model::{Finding, Item, ItemId, ItemKind, SecretText, Timestamp};

#[cfg(feature = "hibp")]
pub use breach::HibpClient;
pub use breach::{Breached, RangeSource, check_breaches};

#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    #[error("OS random generator failed")]
    Rng,
    /// Network or HTTP failure of the breach check. Never contains hashes or passwords.
    #[error("breach check unavailable: {0}")]
    Unavailable(String),
    #[error("malformed breach service response")]
    Response,
}

pub type Result<T, E = Error> = core::result::Result<T, E>;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Options {
    pub now: Timestamp,
    /// zxcvbn score below this is weak (0..=4).
    pub weak_below: u8,
    /// Password unchanged for longer than this is old.
    pub old_after_days: u32,
    /// A card expiring within this many days is reported.
    pub card_expiring_days: u32,
}

impl Options {
    /// Defaults: weak below score 3, old after 365 days, cards expiring within 60 days.
    #[must_use]
    pub const fn new(now: Timestamp) -> Self {
        Self {
            now,
            weak_below: 3,
            old_after_days: 365,
            card_expiring_days: 60,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WeakPassword {
    pub item: ItemId,
    pub score: u8,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OldPassword {
    pub item: ItemId,
    pub age_days: u32,
}

/// Findings; every list holds item ids only, never secrets.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Report {
    pub weak: Vec<WeakPassword>,
    /// Groups of two or more items sharing one password.
    pub reused: Vec<Vec<ItemId>>,
    pub old: Vec<OldPassword>,
    /// Logins on sites known to offer TOTP, without a TOTP set.
    pub missing_2fa: Vec<ItemId>,
    pub passkey_upgrades: Vec<ItemId>,
    pub dismissed_passkey_upgrades: Vec<ItemId>,
    /// Logins with a plain `http://` URL.
    pub insecure_urls: Vec<ItemId>,
    pub expired_cards: Vec<ItemId>,
    /// Cards expiring within `card_expiring_days`.
    pub expiring_cards: Vec<ItemId>,
}

/// `finding` was dismissed on `item` and still holds: password findings (weak, reused, old,
/// breached) only until the password changes after the dismissal; the others until undone.
#[must_use]
pub fn is_dismissed(item: &Item, finding: Finding) -> bool {
    let dismissals = match &item.kind {
        ItemKind::Login(l) => &l.dismissed,
        ItemKind::Card(c) => &c.dismissed,
        _ => return false,
    };
    dismissals.iter().any(|d| {
        d.finding == finding
            && match finding {
                Finding::Weak | Finding::Reused | Finding::Old | Finding::Breached => {
                    age::set_at(item).0 <= d.at.0
                }
                _ => true,
            }
    })
}

/// Active (not trashed) logins with a non-empty password.
pub(crate) fn passwords(items: &[Item]) -> impl Iterator<Item = (&Item, &SecretText)> {
    items
        .iter()
        .filter(|i| i.deleted_at.is_none())
        .filter_map(|item| match &item.kind {
            ItemKind::Login(login) => login
                .password
                .as_ref()
                .filter(|p| !p.expose().is_empty())
                .map(|p| (item, p)),
            _ => None,
        })
}

/// Offline checks: weak, reused, old, missing 2FA.
///
/// # Errors
/// [`Error::Rng`] if the reuse grouping key cannot be drawn.
pub fn analyze(items: &[Item], options: &Options) -> Result<Report> {
    crate::operation_log::run("analyze", || {
        let by_id: HashMap<ItemId, &Item> = items.iter().map(|i| (i.id, i)).collect();
        let open = |id: &ItemId, finding| by_id.get(id).is_none_or(|i| !is_dismissed(i, finding));
        let (expired_cards, expiring_cards) = cards::find(items, options);
        let (passkey_upgrades, dismissed_passkey_upgrades) = passkey_upgrade::find(items);
        let mut reused = reuse::groups(items)?;
        // A group stays while one member is not dismissed: the others still share its password.
        reused.retain(|group| group.iter().any(|id| open(id, Finding::Reused)));
        Ok(Report {
            weak: weak::find(items, options.weak_below)
                .into_iter()
                .filter(|w| open(&w.item, Finding::Weak))
                .collect(),
            reused,
            old: age::find(items, options)
                .into_iter()
                .filter(|o| open(&o.item, Finding::Old))
                .collect(),
            missing_2fa: two_factor::missing(items)
                .into_iter()
                .filter(|id| open(id, Finding::MissingTwoFactor))
                .collect(),
            passkey_upgrades,
            dismissed_passkey_upgrades,
            insecure_urls: insecure::find(items)
                .into_iter()
                .filter(|id| open(id, Finding::InsecureUrl))
                .collect(),
            expired_cards: expired_cards
                .into_iter()
                .filter(|id| open(id, Finding::CardExpired))
                .collect(),
            expiring_cards: expiring_cards
                .into_iter()
                .filter(|id| open(id, Finding::CardExpiring))
                .collect(),
        })
    })
}
