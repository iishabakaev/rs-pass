//! Password, passkey and time-code identities for iOS `QuickType`. Derived while unlocked.
use rs_pass_autofill::identity_domain;
use rs_pass_model::{Item, ItemId, ItemKind, ItemType, Login, UrlMatch, UrlRule};
use rs_pass_otp::{Code, is_time_based};

use crate::{Error, Result, Vault};

/// Public metadata registered with the OS. One record can have several website domains.
#[derive(Debug)]
pub struct CodeIdentity {
    pub item: ItemId,
    pub domain: String,
    pub label: String,
}

/// One system identity. A passkey has a credential ID and its own user handle.
/// The service is the relying party, login host or eligible time-code domain.
#[derive(Debug)]
pub struct QuickTypeIdentity {
    pub item: ItemId,
    pub service: String,
    pub username: String,
    pub time_code: bool,
    pub credential_id: Option<Vec<u8>>,
    pub user_handle: Vec<u8>,
}

fn code_label<'a>(item: &'a Item, login: &'a Login) -> &'a str {
    login
        .username
        .as_deref()
        .filter(|u| !u.is_empty())
        .unwrap_or(&item.title)
}

fn eligible_login(item: &Item) -> Option<&Login> {
    let ItemKind::Login(login) = &item.kind else {
        return None;
    };
    (item.deleted_at.is_none()
        && !login.hide_while_locked
        && login.totp.as_ref().is_some_and(is_time_based))
    .then_some(login)
}

impl Vault {
    /// Host of a login website for password identities and provider display.
    /// App packages, regexes and disabled rules have no website identity.
    #[must_use]
    pub fn password_identity_host(site: &UrlMatch) -> Option<String> {
        if matches!(site.rule, UrlRule::Never | UrlRule::Regex) {
            return None;
        }
        let raw = site.url.trim();
        let url = if raw.contains("://") {
            url::Url::parse(raw).ok()?
        } else {
            url::Url::parse(&format!("https://{raw}")).ok()?
        };
        if !matches!(url.scheme(), "http" | "https") {
            return None;
        }
        Some(url.host_str()?.trim_end_matches('.').to_owned())
    }

    /// Identities of live logins permitted in locked suggestions. Reads the current secret
    /// fields without copying a seed or a generated code into the identity store.
    ///
    /// # Errors
    /// Storage or verification errors while reading the vault.
    pub fn quicktype_identities(&self) -> Result<Vec<QuickTypeIdentity>> {
        let mut identities = Vec::new();
        if !self.suggest_while_locked()? {
            return Ok(identities);
        }
        let (index, latest) = match self.snapshot() {
            Err(Error::TravelHidden) => return Ok(identities),
            result => result?,
        };
        for signed in latest {
            let Some(tier) = index.get(signed.record.id).filter(|tier| {
                tier.item_type == ItemType::Login
                    && tier.deleted_at.is_none()
                    && (!tier.passkeys.is_empty() || !tier.urls.is_empty())
            }) else {
                continue;
            };
            let item = signed.open_item(&self.keys, tier)?;
            let ItemKind::Login(login) = &item.kind else {
                continue;
            };
            if item.deleted_at.is_some() || login.hide_while_locked {
                continue;
            }
            if login
                .password
                .as_ref()
                .is_some_and(|p| !p.expose().is_empty())
                && let Some(name) = login.username.as_deref().filter(|s| !s.is_empty())
            {
                add_hosts(
                    &mut identities,
                    &item,
                    login.urls.iter().filter_map(Self::password_identity_host),
                    name,
                    false,
                );
            }
            if eligible_login(&item).is_some() {
                add_hosts(
                    &mut identities,
                    &item,
                    login.urls.iter().filter_map(identity_domain),
                    code_label(&item, login),
                    true,
                );
            }
            identities.extend(login.passkeys.iter().map(|key| QuickTypeIdentity {
                item: item.id,
                service: key.rp_id.clone(),
                username: key.user_name.clone(),
                time_code: false,
                credential_id: Some(key.credential_id.clone()),
                user_handle: key.user_handle.clone(),
            }));
        }
        Ok(identities)
    }

    /// Time codes only, for callers that maintain their own password identities.
    ///
    /// # Errors
    /// As for [`Self::quicktype_identities`].
    pub fn quicktype_code_identities(&self) -> Result<Vec<CodeIdentity>> {
        Ok(self
            .quicktype_identities()?
            .into_iter()
            .filter(|i| i.time_code)
            .map(|i| CodeIdentity {
                item: i.item,
                domain: i.service,
                label: i.username,
            })
            .collect())
    }

    /// Recheck the selected OS identity against the latest signed item before generating
    /// a code. Account-level locked suggestions must also be enabled on the device.
    ///
    /// # Errors
    /// [`Error::UrlMismatch`] for an ineligible identity, or a storage or integrity error.
    pub fn quicktype_code(&self, id: ItemId, domain: &str, unix_secs: u64) -> Result<Code> {
        self.code_for_identity(id, domain, None, unix_secs)
    }

    /// Recheck a `QuickType` selection including the label supplied to the OS.
    ///
    /// # Errors
    /// As for [`Self::quicktype_code`].
    pub fn code_for_identity(
        &self,
        id: ItemId,
        domain: &str,
        label: Option<&str>,
        unix_secs: u64,
    ) -> Result<Code> {
        if !self.suggest_while_locked()? {
            return Err(Error::UrlMismatch);
        }
        let item = self.get(id)?;
        let login = eligible_login(&item).ok_or(Error::UrlMismatch)?;
        if label.is_some_and(|s| s != code_label(&item, login))
            || !login
                .urls
                .iter()
                .filter_map(identity_domain)
                .any(|d| d == domain)
        {
            return Err(Error::UrlMismatch);
        }
        let uri = login.totp.as_ref().ok_or(Error::UrlMismatch)?;
        Ok(rs_pass_otp::code(uri, unix_secs)?)
    }
}

fn add_hosts(
    out: &mut Vec<QuickTypeIdentity>,
    item: &Item,
    hosts: impl Iterator<Item = String>,
    name: &str,
    time_code: bool,
) {
    let mut hosts: Vec<_> = hosts.collect();
    hosts.sort_unstable();
    hosts.dedup();
    out.extend(hosts.into_iter().map(|service| QuickTypeIdentity {
        item: item.id,
        service,
        username: name.to_owned(),
        time_code,
        credential_id: None,
        user_handle: Vec::new(),
    }));
}
