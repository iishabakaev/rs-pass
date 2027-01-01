//! Passkeys created by the mobile autofill providers (`docs/tech/mobile.md` § Autofill providers):
//! which login gets one, creating it for the OS request, and the passkey upgrade right after a
//! password fill. Same placement as the browser extension's save offer.

use rs_pass_autofill::rp_id_valid_for;
use rs_pass_model::{IndexTier, Item, Timestamp, VaultId};
use rs_pass_passkey::{OsCreation, create_for_os};
use rs_pass_vault::{Scope, Vault};
use std::time::{Duration, Instant};

use crate::save::SaveVault;
use crate::unlocked::UnlockedAccount;
use crate::{FfiError, Result, Target};

/// What the OS asks to create; the provider verified that the calling site or app may use
/// `rp_id`, and the OS or trusted browser built the client data.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct PasskeyCreation {
    pub rp_id: String,
    pub user_name: String,
    pub user_handle: Vec<u8>,
    /// COSE algorithm ids; empty = the `WebAuthn` default.
    pub algorithms: Vec<i64>,
    pub excluded_credential_ids: Vec<Vec<u8>>,
    pub user_verification_required: bool,
}

/// Credential id and `none` attestation object for the native provider's registration reply.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct Registration {
    pub credential_id: Vec<u8>,
    pub attestation_object: Vec<u8>,
}

/// [`UnlockedAccount::passkey_place`] result.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct PasskeyPlace {
    /// An excluded credential is stored already: the RP refuses a second passkey.
    pub exists: bool,
    /// Login to add the passkey to, with its title; none = a new login.
    pub vault_id: Option<String>,
    pub item_id: Option<String>,
    pub title: Option<String>,
    /// Writable vaults for a new login, personal first.
    pub vaults: Vec<SaveVault>,
}

#[uniffi::export]
impl UnlockedAccount {
    /// Where a passkey for `creation` goes: the writable login for its RP with the same
    /// username (trimmed, ASCII case-insensitive), else the first one without a username, else
    /// a new login. A login of another user never gets it.
    ///
    /// # Errors
    /// [`FfiError::Storage`].
    #[expect(
        clippy::needless_pass_by_value,
        reason = "UniFFI passes records and optional strings by value"
    )]
    pub fn passkey_place(&self, creation: PasskeyCreation) -> Result<PasskeyPlace> {
        let vaults = self.lock();
        let exists = excluded(&vaults, &creation)?;
        let mut unnamed = None;
        let mut same_user = None;
        for vault in vaults.iter() {
            if !vault.writable() {
                continue;
            }
            for tier in vault
                .tiers(Scope::Active)
                .filter(|tier| Vault::passkey_site(tier, &creation.rp_id))
            {
                if vault.get(tier.id)?.index_tier() != *tier {
                    continue;
                }
                let place = (vault.id(), tier.id, tier.title.clone());
                if same_name(tier.username.as_deref(), &creation.user_name) {
                    same_user.get_or_insert(place);
                } else if tier.username.as_deref().is_none_or(|u| u.trim().is_empty()) {
                    unnamed.get_or_insert(place);
                }
            }
        }
        let chosen = same_user.or(unnamed);
        Ok(PasskeyPlace {
            exists,
            vault_id: chosen.as_ref().map(|(v, _, _)| v.to_string()),
            item_id: chosen.as_ref().map(|(_, i, _)| i.to_string()),
            title: chosen.map(|(_, _, t)| t),
            vaults: self.writable_vaults(&vaults),
        })
    }

    /// Creates a passkey after biometric or password unlock (user present and verified) and stores it in login
    /// `item_id`, or without one in a new login in `vault_id` (none: the personal vault).
    ///
    /// # Errors
    /// [`FfiError::NotFound`]; [`FfiError::NoMatch`] if the login is not for the RP;
    /// [`FfiError::Invalid`] (also: credential excluded, algorithm or verification unmet);
    /// [`FfiError::Storage`].
    #[expect(
        clippy::needless_pass_by_value,
        reason = "UniFFI passes records and optional strings by value"
    )]
    pub fn passkey_create(
        &self,
        creation: PasskeyCreation,
        vault_id: Option<String>,
        item_id: Option<String>,
    ) -> Result<Registration> {
        let mut vaults = self.lock();
        let id = self.destination_id(&vaults, vault_id.as_deref())?;
        if excluded(&vaults, &creation)? {
            return Err(rs_pass_passkey::Error::Exists.into());
        }
        let vault = vaults
            .iter_mut()
            .find(|v| v.id() == id)
            .ok_or(FfiError::NotFound)?;
        let selected = item_id
            .as_deref()
            .map(|s| {
                vault
                    .tier(crate::item_id(s)?)
                    .cloned()
                    .ok_or(FfiError::NotFound)
            })
            .transpose()?;
        register(vault, &creation, selected.as_ref(), true)
    }

    /// Conditional create (passkey upgrade, no UI): only into login `item_id` that was just
    /// filled, when it is for the RP, holds `user_name` and has no passkey for the RP yet.
    /// Neither user presence nor verification is claimed.
    ///
    /// # Errors
    /// [`FfiError::NotFound`]; [`FfiError::NoMatch`] if the login does not fit;
    /// [`FfiError::Invalid`]; [`FfiError::Storage`].
    #[expect(
        clippy::needless_pass_by_value,
        reason = "UniFFI passes records and optional strings by value"
    )]
    pub fn passkey_upgrade(
        &self,
        creation: PasskeyCreation,
        vault_id: &str,
        item_id: &str,
    ) -> Result<Registration> {
        let mut vaults = self.lock();
        let grant = self.replace_upgrade(None).ok_or(FfiError::NoMatch)?;
        if grant.vault != crate::vault_id(vault_id)?
            || grant.login.id != crate::item_id(item_id)?
            || !grant.allows(&creation)
        {
            return Err(FfiError::NoMatch);
        }
        if excluded(&vaults, &creation)? {
            return Err(rs_pass_passkey::Error::Exists.into());
        }
        let vault = vaults
            .iter_mut()
            .find(|v| v.id() == grant.vault)
            .ok_or(FfiError::NotFound)?;
        register(vault, &creation, Some(&grant.login), false)
    }

    /// Locks every vault but `vault_id`: what stays open after a password fill for a passkey
    /// upgrade.
    ///
    /// # Errors
    /// [`FfiError::Invalid`] for a malformed id.
    pub fn retain_vault(&self, vault_id: &str) -> Result<()> {
        let id = crate::vault_id(vault_id)?;
        self.lock().retain(|v| v.id() == id);
        Ok(())
    }
}

/// One opportunity on the account that actually released the password.
#[derive(Debug)]
pub(crate) struct Upgrade {
    vault: VaultId,
    login: IndexTier,
    host: Option<String>,
    issued: Instant,
}

impl Upgrade {
    pub(crate) fn new(item: &Item, target: &Target) -> Self {
        let host = match target {
            Target::Web { url } => Some(
                url::Url::parse(url)
                    .ok()
                    .and_then(|u| u.host_str().map(str::to_owned))
                    .unwrap_or_default(),
            ),
            Target::App { .. } => None,
        };
        Self {
            vault: item.vault_id,
            login: item.index_tier(),
            host,
            issued: Instant::now(),
        }
    }

    fn allows(&self, request: &PasskeyCreation) -> bool {
        self.issued.elapsed() < Duration::from_secs(120)
            && self
                .host
                .as_ref()
                .is_none_or(|host| rp_id_valid_for(host, &request.rp_id))
            && Vault::passkey_site(&self.login, &request.rp_id)
            && same_name(self.login.username.as_deref(), &request.user_name)
            && !self
                .login
                .passkeys
                .iter()
                .any(|key| key.rp_id == request.rp_id)
    }
}

impl UnlockedAccount {
    pub(crate) fn replace_upgrade(&self, grant: Option<Upgrade>) -> Option<Upgrade> {
        std::mem::replace(
            &mut *self
                .upgrade
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
            grant,
        )
    }
}

fn excluded(vaults: &[Vault], creation: &PasskeyCreation) -> Result<bool> {
    for v in vaults {
        if v.has_excluded_passkey(&creation.rp_id, &creation.excluded_credential_ids)? {
            return Ok(true);
        }
    }
    Ok(false)
}

fn register(
    vault: &mut Vault,
    creation: &PasskeyCreation,
    selected: Option<&IndexTier>,
    confirmed: bool,
) -> Result<Registration> {
    let request = OsCreation {
        rp_id: &creation.rp_id,
        user_handle: &creation.user_handle,
        user_name: &creation.user_name,
        algorithms: &creation.algorithms,
        excluded: &creation.excluded_credential_ids,
        user_verification_required: creation.user_verification_required,
        user_present: confirmed,
        user_verified: confirmed,
    };
    // Exclusions are checked against signed index metadata across the account
    // above and again under the destination writer lock.
    let (passkey, out) = create_for_os(&request, &[], Timestamp(crate::policy::now_ms()))?;
    if !vault.store_generated_passkey(
        passkey,
        &creation.excluded_credential_ids,
        selected,
        !confirmed,
    )? {
        return Err(rs_pass_passkey::Error::Exists.into());
    }
    Ok(Registration {
        credential_id: out.credential_id,
        attestation_object: out.attestation_object,
    })
}

fn same_name(stored: Option<&str>, user_name: &str) -> bool {
    stored
        .unwrap_or_default()
        .trim()
        .eq_ignore_ascii_case(user_name.trim())
}
