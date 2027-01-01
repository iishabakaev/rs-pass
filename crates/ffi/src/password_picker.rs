//! Unlocked password selection for the native provider list.

use std::cmp::Reverse;

use rs_pass_model::{IndexTier, ItemKind, Timestamp};
use rs_pass_vault::Scope;

use crate::suggest::{self, Suggestion, Target};
use crate::{CredentialSelection, FfiError, Login, Result, UnlockedAccount};

#[derive(Debug, Default, uniffi::Record)]
pub struct PasswordPicker {
    pub favorites: Vec<Suggestion>,
    pub recent: Vec<Suggestion>,
    pub results: Vec<Suggestion>,
}

#[uniffi::export]
impl UnlockedAccount {
    /// An empty query shows favorites and the five most recently used logins on this device.
    ///
    /// # Errors
    /// Returns a storage error if a vault cannot be read.
    pub fn password_picker(&self, query: &str) -> Result<PasswordPicker> {
        let query = query.trim();
        let mut picker = PasswordPicker::default();
        let mut recent = Vec::new();
        for vault in self.lock().iter() {
            let name = vault.name()?;
            if !query.is_empty() {
                for tier in vault.search(query, Scope::Active)? {
                    picker
                        .results
                        .extend(suggest::password_row(vault, &name, &tier)?);
                }
                continue;
            }
            let used = vault.last_used()?;
            for tier in vault.tiers(Scope::Active) {
                let at = used.get(&tier.id);
                if (tier.favorite || at.is_some())
                    && let Some(row) = suggest::password_row(vault, &name, tier)?
                {
                    if tier.favorite {
                        picker.favorites.push(row.clone());
                    }
                    if let Some(at) = at {
                        recent.push((Reverse(*at), row));
                    }
                }
            }
        }
        picker
            .favorites
            .sort_by_cached_key(|s| s.title.to_lowercase());
        recent.sort_by_key(|(at, _)| *at);
        picker.recent = recent.into_iter().take(5).map(|(_, s)| s).collect();
        Ok(picker)
    }

    /// The HTTPS origin requiring confirmation, or none for an ordinary matching fill.
    ///
    /// # Errors
    /// Refuses missing or ineligible entries and unsafe overrides.
    pub fn password_destination(
        &self,
        selection: &CredentialSelection,
        target: &Target,
    ) -> Result<Option<String>> {
        let (_, item) = selection.current(&self.lock())?;
        check_password(&item, selection)?;
        destination(&item.index_tier(), target)
    }

    /// One manual fill after the user confirmed the displayed origin. Never adds a site.
    ///
    /// # Errors
    /// Refuses changed eligibility, unsafe targets and mismatched confirmations.
    pub fn confirmed_password(
        &self,
        selection: &CredentialSelection,
        target: &Target,
        origin: &str,
    ) -> Result<Login> {
        self.fill_password(selection, target, Some(origin))
    }
}

fn destination(tier: &IndexTier, target: &Target) -> Result<Option<String>> {
    if suggest::matches(tier, target) {
        return Ok(None);
    }
    let Target::Web { url } = target else {
        return Err(FfiError::NoMatch);
    };
    let page = url::Url::parse(url).map_err(|_| FfiError::NoMatch)?;
    if page.scheme() != "https"
        || page.host().is_none()
        || !page.username().is_empty()
        || page.password().is_some()
    {
        return Err(FfiError::NoMatch);
    }
    Ok(Some(page.origin().ascii_serialization()))
}

fn check_password<'a>(
    item: &'a rs_pass_model::Item,
    selection: &CredentialSelection,
) -> Result<&'a str> {
    let ItemKind::Login(login) = &item.kind else {
        return Err(FfiError::NoMatch);
    };
    selection.check_username(login)?;
    login
        .password
        .as_ref()
        .map(rs_pass_model::SecretText::expose)
        .filter(|s| !s.is_empty())
        .ok_or(FfiError::NoMatch)
}

impl UnlockedAccount {
    pub(crate) fn fill_password(
        &self,
        selection: &CredentialSelection,
        target: &Target,
        confirmed: Option<&str>,
    ) -> Result<Login> {
        let mut vaults = self.lock();
        self.replace_upgrade(None);
        let (vault, item) = selection.current(&vaults)?;
        let password = check_password(&item, selection)?;
        let current = item.index_tier();
        if destination(&current, target)?.as_deref() != confirmed
            || (confirmed.is_some()
                && (selection.from_locked || vault.tier(item.id) != Some(&current)))
        {
            return Err(FfiError::NoMatch);
        }
        if confirmed.is_none() && !selection.username.trim().is_empty() && vault.writable() {
            self.replace_upgrade(Some(crate::passkey::Upgrade::new(&item, target)));
        }
        let id = vault.id();
        crate::unlocked::filled(vault, item.id);
        if let Some(v) = vaults.iter_mut().find(|v| v.id() == id) {
            let _ = v.mark_used(item.id, Timestamp(crate::policy::now_ms()));
        }
        Ok(Login {
            username: selection.username.clone(),
            password: password.to_owned(),
        })
    }
}
