//! Passkeys of a login changed from the vault side: added by an import, deleted by the user
//! (`docs/product/item-types.md` § passkey). Creation and sign-in run in `crates/passkey`
//! through the browser extension.

use rs_pass_model::{IndexTier, ItemId, ItemKind, ItemType, Passkey, UrlRule};

use crate::{Error, Result, Scope, Vault};

impl Vault {
    /// Active credentials of the RP, including standalone passkeys and logins
    /// without a matching website. No private key is needed to check exclusions.
    ///
    /// # Errors
    /// Storage or verification errors reading the current signed index.
    pub fn has_excluded_passkey(&self, rp_id: &str, excluded: &[Vec<u8>]) -> Result<bool> {
        if excluded.is_empty() {
            return Ok(false);
        }
        let (index, _) = self.snapshot()?;
        Ok(index.tiers(Scope::Active).any(|t| {
            t.passkeys
                .iter()
                .any(|key| key.rp_id == rp_id && excluded.contains(&key.credential_id))
        }))
    }

    /// Does this login have a website for the requested RP?
    #[must_use]
    pub fn passkey_site(tier: &IndexTier, rp_id: &str) -> bool {
        tier.item_type == ItemType::Login
            && tier.deleted_at.is_none()
            && tier.urls.iter().any(|u| {
                !matches!(u.rule, UrlRule::Never | UrlRule::Regex)
                    && url::Url::parse(&u.url).is_ok_and(|url| {
                        matches!(url.scheme(), "http" | "https")
                            && url
                                .host_str()
                                .is_some_and(|host| rs_pass_autofill::rp_id_valid_for(host, rp_id))
                    })
            })
    }

    /// Store a newly generated passkey. The destination is either the reviewed
    /// login or a new login. A concurrent exclusion returns false without saving.
    ///
    /// # Errors
    /// Changed login or RP, missing write access, or a storage error.
    pub fn store_generated_passkey(
        &mut self,
        passkey: Passkey,
        excluded: &[Vec<u8>],
        selected: Option<&IndexTier>,
        upgrade: bool,
    ) -> Result<bool> {
        self.batch(|vault| {
            vault.check_writable()?;
            if vault.has_excluded_passkey(&passkey.rp_id, excluded)? {
                return Ok(false);
            }
            if let Some(shown) = selected {
                vault.edit_current(shown.id, |item, _, _| {
                    let current = item.index_tier();
                    if !Self::passkey_site(&current, &passkey.rp_id)
                        || current.username != shown.username
                        || current.title != shown.title
                        || current.urls != shown.urls
                        || current.passkeys != shown.passkeys
                    {
                        return Err(Error::UrlMismatch);
                    }
                    let ItemKind::Login(login) = &mut item.kind else {
                        return Err(Error::NotFound(shown.id));
                    };
                    let name = login.username.as_deref().unwrap_or_default().trim();
                    if upgrade
                        && (name.is_empty()
                            || login
                                .password
                                .as_ref()
                                .is_none_or(|p| p.expose().is_empty())
                            || login.passkeys.iter().any(|p| p.rp_id == passkey.rp_id))
                    {
                        return Err(Error::UrlMismatch);
                    }
                    if name.is_empty() {
                        if !passkey.user_name.trim().is_empty() {
                            login.username = Some(passkey.user_name.trim().to_owned());
                        }
                    } else if !name.eq_ignore_ascii_case(passkey.user_name.trim()) {
                        return Err(Error::UrlMismatch);
                    }
                    login.passkeys.push(passkey);
                    Ok(Some(()))
                })?;
            } else {
                if upgrade {
                    return Err(Error::UrlMismatch);
                }
                let url = format!("https://{}", passkey.rp_id);
                let mut item = crate::new_login(
                    &url,
                    &passkey.user_name,
                    "",
                    None,
                    vault.default_url_rule()?,
                )
                .ok_or(Error::UrlMismatch)?;
                let ItemKind::Login(login) = &mut item.kind else {
                    return Err(Error::Format);
                };
                login.password = None;
                login.passkeys.push(passkey);
                vault.put(item)?;
            }
            Ok(true)
        })
    }

    /// Append `passkeys` to login `id` as one edit ([`Self::put`]: new revision, the previous
    /// version stays in history).
    ///
    /// # Errors
    /// [`Error::NotFound`] if `id` is no login here; [`Error::ReadOnly`]; storage and crypto
    /// errors.
    pub(crate) fn add_passkeys(&mut self, id: ItemId, passkeys: Vec<Passkey>) -> Result<()> {
        let mut item = self.get(id)?;
        let ItemKind::Login(login) = &mut item.kind else {
            return Err(Error::NotFound(id));
        };
        login.passkeys.extend(passkeys);
        self.put(item)
    }

    /// Delete the passkey `credential_id` from login `id` as one edit ([`Self::put`]): the
    /// version before, with the passkey, stays in history, so restoring it brings the passkey
    /// back; purging the item removes it for good.
    ///
    /// # Errors
    /// [`Error::NotFound`] if `id` is no login here or holds no such passkey;
    /// [`Error::ReadOnly`]; storage and crypto errors.
    pub fn remove_passkey(&mut self, id: ItemId, credential_id: &[u8]) -> Result<()> {
        let mut item = self.get(id)?;
        let ItemKind::Login(login) = &mut item.kind else {
            return Err(Error::NotFound(id));
        };
        let before = login.passkeys.len();
        login.passkeys.retain(|p| p.credential_id != credential_id);
        if login.passkeys.len() == before {
            return Err(Error::NotFound(id));
        }
        self.put(item)
    }
}
