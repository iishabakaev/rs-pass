//! Confirm the reviewed login while the target file's writer lock is held.

use rs_pass_autofill::{match_url, matches_password_update};
use rs_pass_model::{Item, ItemId, ItemKind, SecretText, UrlMatch, UrlRule, VaultId};

use super::{
    Decision, app_package, automatic_url, decide, elsewhere, marker, matches_username, new_login,
    password_of,
};
use crate::{Error, Result, Vault};

enum Confirmation<'a> {
    Save,
    SaveNew,
    Update(ItemId, &'a str),
    AddSite(ItemId, &'a str),
}

impl Vault {
    /// Confirm New or the exact (item, revision) Update offered by [`Self::review_login`].
    /// The caller supplies the visible vaults in review order and the chosen vault ID.
    /// Returns (item, changed). An already stored pair needs no write or activity event.
    ///
    /// # Errors
    /// Missing destination, invalid URL or password, stale selection, write refusal, or storage error.
    pub fn save_submitted_login(
        vaults: &mut [Self],
        target: VaultId,
        url: &str,
        username: &str,
        password: &str,
        title: Option<&str>,
        update: Option<(ItemId, &str)>,
    ) -> Result<(ItemId, bool)> {
        let action = update.map_or(Confirmation::SaveNew, |(id, rev)| {
            Confirmation::Update(id, rev)
        });
        Self::confirm_submission(vaults, target, url, username, password, title, action)
    }

    /// Confirm a browser Save or Add site. Recheck the cross-site alternative
    /// under the same writer lock. Explicit Save as new uses [`Self::save_submitted_login`].
    ///
    /// # Errors
    /// As for [`Self::save_submitted_login`].
    pub fn save_or_add_login_site(
        vaults: &mut [Self],
        target: VaultId,
        url: &str,
        username: &str,
        password: &str,
        add: Option<(ItemId, &str)>,
    ) -> Result<(ItemId, bool)> {
        let action = add.map_or(Confirmation::Save, |(id, rev)| {
            Confirmation::AddSite(id, rev)
        });
        Self::confirm_submission(vaults, target, url, username, password, None, action)
    }

    fn confirm_submission(
        vaults: &mut [Self],
        target: VaultId,
        url: &str,
        username: &str,
        password: &str,
        title: Option<&str>,
        action: Confirmation<'_>,
    ) -> Result<(ItemId, bool)> {
        let pos = vaults
            .iter()
            .position(|v| v.id() == target)
            .ok_or(Error::NotMember)?;
        let (before, tail) = vaults.split_at_mut(pos);
        let (dest, after) = tail.split_first_mut().ok_or(Error::NotMember)?;
        dest.batch(|v| {
            let all = before
                .iter()
                .chain(std::iter::once(&*v))
                .chain(after.iter());
            match (decide(all.clone(), url, username, password)?, action) {
                (Decision::Stored(id), _) => Ok((id, false)),
                (Decision::ReadOnly, _) => Err(Error::ReadOnly),
                (Decision::New, Confirmation::AddSite(id, revision)) => {
                    let found = elsewhere(all, username, password)?.ok_or(Error::NotFound(id))?;
                    if found.vault != target || found.item != id {
                        return Err(Error::NotFound(id));
                    }
                    let changed = v.confirm_login_site_at(id, url, username, password, revision)?;
                    Ok((id, changed))
                }
                (Decision::New, action @ (Confirmation::Save | Confirmation::SaveNew)) => {
                    if matches!(action, Confirmation::Save)
                        && let Some(found) = elsewhere(all, username, password)?
                    {
                        return Err(Error::NotFound(found.item));
                    }
                    v.check_writable()?;
                    let item = new_login(url, username, password, title, v.default_url_rule()?)
                        .ok_or(Error::UrlMismatch)?;
                    let id = item.id;
                    v.put(item)?;
                    Ok((id, true))
                }
                (Decision::Update(found), Confirmation::Update(id, revision))
                    if found.vault == target && found.item == id =>
                {
                    v.reviewed_login(id, Some(revision))?;
                    v.set_login_password(id, url, username, password)?;
                    Ok((id, true))
                }
                (Decision::Update(found), _) => Err(Error::NotFound(found.item)),
                (Decision::New, Confirmation::Update(id, _)) => Err(Error::NotFound(id)),
            }
        })
    }

    /// Reject a changed account, password or site selection. A parallel note edit
    /// can be retained if the reviewed signed record is still available.
    fn reviewed_login(&self, id: ItemId, expected: Option<&str>) -> Result<Item> {
        let current = self.current_revision(id)?;
        if current.item.deleted_at.is_some() {
            return Err(Error::NotFound(id));
        }
        let Some(expected) = expected.filter(|s| *s != Self::login_revision(&current)) else {
            return Ok(current.item);
        };
        let old = self
            .records(id)?
            .into_iter()
            .find(|r| !r.record.deleted && marker(r) == expected)
            .ok_or(Error::NotFound(id))?;
        let old = old.open_item(&self.keys, &old.open_index(&self.keys)?)?;
        let (ItemKind::Login(a), ItemKind::Login(b)) = (&old.kind, &current.item.kind) else {
            return Err(Error::NotFound(id));
        };
        if old.deleted_at.is_some()
            || old.title != current.item.title
            || a.username != b.username
            || a.urls != b.urls
            || password_of(&old) != password_of(&current.item)
        {
            return Err(Error::NotFound(id));
        }
        Ok(current.item)
    }

    /// Add a website to a live login if it does not match yet.
    ///
    /// # Errors
    /// Missing login, unsuitable site or rule, write refusal or storage error.
    pub fn add_login_site(&mut self, id: ItemId, url: &str) -> Result<bool> {
        self.add_site(id, url, None, None, |_| Ok(()))
            .map(|((), changed)| changed)
    }

    /// Prepare a fill against the selected login and its proposed URL before committing.
    /// The result is released only after the transaction succeeds.
    ///
    /// # Errors
    /// As for [`Self::add_login_site`], also a stale selection or a failed fill.
    pub fn add_login_site_at<T>(
        &mut self,
        id: ItemId,
        url: &str,
        revision: &str,
        prepare: impl FnOnce(&Item) -> Result<T>,
    ) -> Result<(T, bool)> {
        self.add_site(id, url, None, Some(revision), prepare)
    }

    /// Confirm a submitted pair for a login on another site.
    ///
    /// # Errors
    /// As for [`Self::add_login_site`], also a changed username or password.
    pub fn confirm_login_site(
        &mut self,
        id: ItemId,
        url: &str,
        username: &str,
        password: &str,
    ) -> Result<bool> {
        self.add_site(id, url, Some((username, password)), None, |_| Ok(()))
            .map(|((), changed)| changed)
    }

    /// Confirm the submitted pair and the login revision shown in the Add site prompt.
    ///
    /// # Errors
    /// As for [`Self::confirm_login_site`], also a stale selection.
    pub fn confirm_login_site_at(
        &mut self,
        id: ItemId,
        url: &str,
        username: &str,
        password: &str,
        revision: &str,
    ) -> Result<bool> {
        self.add_site(id, url, Some((username, password)), Some(revision), |_| {
            Ok(())
        })
        .map(|((), changed)| changed)
    }

    fn add_site<T>(
        &mut self,
        id: ItemId,
        url: &str,
        submitted: Option<(&str, &str)>,
        expected: Option<&str>,
        prepare: impl FnOnce(&Item) -> Result<T>,
    ) -> Result<(T, bool)> {
        let parsed = url::Url::parse(url).map_err(|_| Error::Format)?;
        if !matches!(parsed.scheme(), "http" | "https") || parsed.host_str().is_none() {
            return Err(Error::Format);
        }
        self.batch(|v| {
            v.check_writable()?;
            let mut item = v.reviewed_login(id, expected)?;
            let ItemKind::Login(login) = &mut item.kind else {
                return Err(Error::NotFound(id));
            };
            if let Some((username, password)) = submitted
                && (username.trim().is_empty()
                    || password.is_empty()
                    || !matches_username(login.username.as_deref(), username)
                    || login.password.as_ref().map(SecretText::expose) != Some(password))
            {
                return Err(Error::NotFound(id));
            }
            if login.urls.iter().any(|u| match_url(url, u).is_some()) {
                return Ok((prepare(&item)?, false));
            }
            let rule = v.default_url_rule()?;
            let site = automatic_url(url, &parsed, rule)
                .filter(|_| rule != UrlRule::Never)
                .ok_or(Error::UrlMismatch)?;
            login.urls.push(UrlMatch { url: site, rule });
            let result = prepare(&item)?;
            v.put(item)?;
            Ok((result, true))
        })
    }

    /// Set a password on an active login, retaining the previous one in history.
    /// Use [`Self::save_submitted_login`] to confirm a previously reviewed Update.
    ///
    /// # Errors
    /// Missing or changed username, invalid URL or password, write refusal or storage error.
    pub fn set_login_password(
        &mut self,
        id: ItemId,
        url: &str,
        username: &str,
        password: &str,
    ) -> Result<()> {
        if password.is_empty() {
            return Err(Error::Format);
        }
        self.edit_current(id, |item, _, _| {
            let ItemKind::Login(login) = &mut item.kind else {
                return Err(Error::NotFound(id));
            };
            if !matches_username(login.username.as_deref(), username) {
                return Err(Error::NotFound(id));
            }
            let matches = match app_package(url) {
                Some(package) => login.urls.iter().any(|u| {
                    app_package(&u.url) == Some(package)
                        && !matches!(u.rule, UrlRule::Never | UrlRule::Regex)
                }),
                None => matches_password_update(url, &login.urls),
            };
            if !matches {
                return Err(Error::UrlMismatch);
            }
            if login.password.as_ref().map(SecretText::expose) == Some(password) {
                return Ok(None);
            }
            login.password = Some(SecretText::from(password.to_owned()));
            Ok(Some(()))
        })?;
        Ok(())
    }
}
