//! One-time codes of matching logins for native autofill providers.

use std::time::{SystemTime, UNIX_EPOCH};

use rs_pass_model::ItemKind;
use rs_pass_vault::Scope;
use secrecy::ExposeSecret as _;

use crate::suggest::{self, CredentialKind, Suggestion, Target};
use crate::unlocked::{CredentialSelection, UnlockedAccount, filled};
use crate::{FfiError, Result};

/// Current code of a login's TOTP; native code passes it to the OS and drops it.
#[derive(Clone, PartialEq, Eq, uniffi::Record)]
pub struct OneTimeCode {
    pub code: String,
    /// Seconds until the code changes.
    pub remaining_secs: u64,
}

impl core::fmt::Debug for OneTimeCode {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("OneTimeCode").finish_non_exhaustive()
    }
}

/// A locally committed HOTP code for one explicit native fill. Neither seed nor counter
/// crosses the FFI boundary. Losing this value after commit still consumed its counter.
#[derive(Clone, PartialEq, Eq, uniffi::Record)]
pub struct CounterCode {
    pub code: String,
}

impl core::fmt::Debug for CounterCode {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("CounterCode").finish_non_exhaustive()
    }
}

#[uniffi::export]
impl UnlockedAccount {
    /// Matching logins with a valid built-in HOTP. This unlocked-only list exposes no
    /// seed, code or counter and never consumes. Native UI must confirm a separate action.
    ///
    /// # Errors
    /// [`FfiError::Storage`]; [`FfiError::Invalid`] if an item fails to decrypt.
    pub fn counter_code_suggestions(&self, target: &Target) -> Result<Vec<Suggestion>> {
        self.code_suggestions(target, CredentialKind::CounterCode)
    }

    /// Logins for `target` that hold a TOTP, best first (ranked as
    /// [`UnlockedAccount::suggestions`]), kind [`CredentialKind::OneTimeCode`].
    ///
    /// # Errors
    /// [`FfiError::Storage`]; [`FfiError::Invalid`] if an item fails to decrypt.
    pub fn one_time_code_suggestions(&self, target: &Target) -> Result<Vec<Suggestion>> {
        self.code_suggestions(target, CredentialKind::OneTimeCode)
    }

    /// A selected iOS keyboard identity, after biometric unlock and a check of locked
    /// suggestions on the device. Uses the current signed item to authorize the domain.
    ///
    /// # Errors
    /// [`FfiError::NoMatch`] when the OS identity is stale or ineligible.
    pub fn quicktype_code(
        &self,
        selection: &CredentialSelection,
        domain: &str,
    ) -> Result<OneTimeCode> {
        let vaults = self.lock();
        let id = crate::item_id(&selection.item_id)?;
        let vault_id = crate::vault_id(&selection.vault_id)?;
        let vault = vaults
            .iter()
            .find(|v| v.id() == vault_id)
            .ok_or(FfiError::NotFound)?;
        let code = vault.code_for_identity(id, domain, Some(&selection.username), unix_now())?;
        filled(vault, id);
        Ok(OneTimeCode::from(code))
    }

    /// Current TOTP code of a login that matches `target`.
    ///
    /// # Errors
    /// [`FfiError::NotFound`] (item or no TOTP); [`FfiError::NoMatch`] if the item does not
    /// match `target`; [`FfiError::Invalid`] if the stored URI no longer parses.
    pub fn one_time_code(
        &self,
        selection: &CredentialSelection,
        target: &Target,
    ) -> Result<OneTimeCode> {
        let vaults = self.lock();
        let (vault, item) = selection.current(&vaults)?;
        if !suggest::matches(&item.index_tier(), target) {
            return Err(FfiError::NoMatch);
        }
        let ItemKind::Login(login) = item.kind else {
            return Err(FfiError::NoMatch);
        };
        selection.check_username(&login)?;
        let uri = login.totp.ok_or(FfiError::NotFound)?;
        let code = rs_pass_otp::code(&uri, unix_now()).map_err(|e| FfiError::Invalid {
            reason: e.to_string(),
        })?;
        filled(vault, item.id);
        Ok(OneTimeCode::from(code))
    }
}

impl UnlockedAccount {
    fn code_suggestions(&self, target: &Target, kind: CredentialKind) -> Result<Vec<Suggestion>> {
        let mut all = Vec::new();
        for vault in self.lock().iter() {
            let name = vault.name()?;
            for (tier, rank) in suggest::ranked(&vault.list(Scope::Active)?, target) {
                let item = vault.get(tier.id)?;
                let ItemKind::Login(login) = &item.kind else {
                    continue;
                };
                let Some(uri) = &login.totp else {
                    continue;
                };
                if item.index_tier() != *tier {
                    continue;
                }
                let available = if kind == CredentialKind::CounterCode {
                    rs_pass_otp::is_hotp(uri).unwrap_or(false)
                        && vault.can_generate_hotp(item.id, None)?
                } else {
                    rs_pass_otp::is_time_based(uri)
                };
                if !available {
                    continue;
                }
                let mut entry = suggest::password(vault.id(), tier);
                entry.kind = kind;
                entry.describe(&name, tier);
                all.push(suggest::Ranked {
                    kind: rank,
                    favorite: tier.favorite,
                    entry,
                });
            }
        }
        Ok(suggest::finish(all))
    }
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

impl From<rs_pass_otp::Code> for OneTimeCode {
    fn from(code: rs_pass_otp::Code) -> Self {
        Self {
            code: code.value.expose_secret().to_owned(),
            remaining_secs: code.remaining_secs,
        }
    }
}
