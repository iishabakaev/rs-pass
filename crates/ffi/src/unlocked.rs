//! Unlocked account: secrets for one picked item, passkey assertions, locked index refresh.

use std::path::PathBuf;
use std::sync::{Mutex, MutexGuard};

use rs_pass_crypto::Kek;
use rs_pass_model::{Item, ItemKind, VaultId};
use rs_pass_vault::{FileSecretKeyStore, SecretKeyStore as _, Vault};
use secrecy::SecretString;
use zeroize::Zeroize as _;

use crate::suggest::{self, Suggestion, Target};
use crate::{FfiError, Result};

/// Identity shown to the user. For a passkey use its own user name. For
/// a `QuickType` code use the registered label, which can be the item title.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct CredentialSelection {
    pub vault_id: String,
    pub item_id: String,
    pub username: String,
    /// Recheck visibility for a locked suggestion or OS identity.
    pub from_locked: bool,
}

impl CredentialSelection {
    pub(crate) fn current<'a>(&self, vaults: &'a [Vault]) -> Result<(&'a Vault, Item)> {
        let v = crate::vault_id(&self.vault_id)?;
        let vault = vaults
            .iter()
            .find(|vault| vault.id() == v)
            .ok_or(FfiError::NotFound)?;
        let item = vault.get(crate::item_id(&self.item_id)?)?;
        let ItemKind::Login(login) = &item.kind else {
            return Err(FfiError::NotFound);
        };
        if item.deleted_at.is_some()
            || (self.from_locked && (login.hide_while_locked || !vault.suggest_while_locked()?))
        {
            return Err(FfiError::NoMatch);
        }
        Ok((vault, item))
    }

    pub(crate) fn check_username(&self, login: &rs_pass_model::Login) -> Result<()> {
        if login.username.as_deref().unwrap_or_default() != self.username {
            return Err(FfiError::NoMatch);
        }
        Ok(())
    }
}

/// Username and password for filling; native code passes them to the OS and drops them.
#[derive(Clone, PartialEq, Eq, uniffi::Record)]
pub struct Login {
    pub username: String,
    pub password: String,
}

impl core::fmt::Debug for Login {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Login").finish_non_exhaustive()
    }
}

/// `WebAuthn` assertion over the OS-provided `clientDataHash`.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct Assertion {
    pub credential_id: Vec<u8>,
    pub authenticator_data: Vec<u8>,
    pub signature: Vec<u8>,
    /// Empty if the passkey has none.
    pub user_handle: Vec<u8>,
}

/// Every vault of the account that the KEK opens. Drop = lock.
#[derive(Debug, uniffi::Object)]
pub struct UnlockedAccount {
    data_dir: PathBuf,
    pub(crate) personal: Option<VaultId>,
    vaults: Mutex<Vec<Vault>>,
    pub(crate) upgrade: Mutex<Option<crate::passkey::Upgrade>>,
}

#[uniffi::export]
impl UnlockedAccount {
    /// Open all vaults with a KEK from the biometric store; vaults it does not open are skipped.
    /// Counts as an unlock for the biometric policy (`crate::biometric_unlock_allowed`).
    ///
    /// # Errors
    /// [`FfiError::WrongKey`] if it opens none; [`FfiError::Storage`].
    #[uniffi::constructor]
    pub fn with_kek(data_dir: String, kek: Vec<u8>) -> Result<Self> {
        let account = Self::open(PathBuf::from(data_dir), &crate::kek(kek)?)?;
        crate::policy::unlocked(&account.data_dir, account.personal, false);
        Ok(account)
    }

    /// Master password + the Secret Key stored in `key_dir` (one Argon2id run, then the KEK
    /// opens every vault). Android unlock activity only. Counts as a master-password unlock for
    /// the biometric policy.
    ///
    /// # Errors
    /// [`FfiError::NotFound`] without a personal vault or stored Secret Key;
    /// [`FfiError::WrongKey`]; [`FfiError::Storage`].
    #[uniffi::constructor]
    pub fn with_password(data_dir: String, key_dir: String, mut password: String) -> Result<Self> {
        let secret = SecretString::from(password.as_str());
        password.zeroize();
        let data_dir = PathBuf::from(data_dir);
        let personal = data_dir.join("vault.rspass");
        if !personal.is_file() {
            return Err(FfiError::NotFound);
        }
        let id = Vault::peek_id(&personal)?;
        let secret_key = FileSecretKeyStore::new(PathBuf::from(key_dir))
            .load(id)?
            .ok_or(FfiError::NotFound)?;
        let kek = Vault::unlock_key(&personal, &secret, &secret_key)?;
        let account = Self::open(data_dir, &kek)?;
        if account.personal != Some(id) {
            return Err(FfiError::NotFound);
        }
        crate::policy::unlocked(&account.data_dir, account.personal, true);
        Ok(account)
    }

    /// Compare to the Personal ID captured with a pending native request.
    #[must_use]
    pub fn personal_vault_id(&self) -> Option<String> {
        self.personal
            .filter(|_| self.current_profile())
            .map(|id| id.to_string())
    }

    /// Logins and passkeys for `target`, best first; as [`crate::LockedAccount::suggestions`].
    ///
    /// # Errors
    /// [`FfiError::Storage`].
    pub fn suggestions(&self, target: &Target) -> Result<Vec<Suggestion>> {
        let mut all = Vec::new();
        for vault in self.lock().iter() {
            all.extend(suggest::unlocked(vault, target, false)?);
        }
        Ok(suggest::finish(all))
    }

    /// Fuzzy search; as [`crate::LockedAccount::search`].
    ///
    /// # Errors
    /// [`FfiError::Storage`].
    pub fn search(&self, query: &str) -> Result<Vec<Suggestion>> {
        let mut out = Vec::new();
        for vault in self.lock().iter() {
            out.extend(suggest::search(vault, query)?);
        }
        Ok(out)
    }

    /// Name-only candidates for a username field. No password is required.
    ///
    /// # Errors
    /// The vault cannot be read.
    pub fn username_suggestions(&self, target: &Target) -> Result<Vec<Suggestion>> {
        let mut all = Vec::new();
        for v in self.lock().iter() {
            all.extend(suggest::unlocked(v, target, true)?);
        }
        Ok(suggest::finish(all))
    }

    /// Fill a username field without releasing a password or granting an upgrade.
    ///
    /// # Errors
    /// The selected name or target is no longer available.
    pub fn username(&self, selection: &CredentialSelection, target: &Target) -> Result<String> {
        let vaults = self.lock();
        self.replace_upgrade(None);
        let (v, item) = selection.current(&vaults)?;
        if selection.username.is_empty() || !suggest::matches(&item.index_tier(), target) {
            return Err(FfiError::NoMatch);
        }
        let ItemKind::Login(login) = item.kind else {
            return Err(FfiError::NoMatch);
        };
        selection.check_username(&login)?;
        filled(v, item.id);
        Ok(selection.username.clone())
    }

    /// A password credential matching the selected name and current destination.
    ///
    /// # Errors
    /// [`FfiError::NotFound`] or [`FfiError::NoMatch`] when the choice is no longer valid.
    pub fn login(&self, selection: &CredentialSelection, target: &Target) -> Result<Login> {
        self.fill_password(selection, target, None)
    }

    /// Sign `client_data_hash` with the passkey `credential_id` of the item for `rp_id`.
    ///
    /// # Errors
    /// [`FfiError::NotFound`] (item, credential or RP ID); [`FfiError::Invalid`].
    #[expect(
        clippy::needless_pass_by_value,
        reason = "UniFFI: `Vec<u8>` is ByteArray/Data, `&[u8]` would be a Kotlin ByteBuffer"
    )]
    pub fn passkey_assertion(
        &self,
        selection: &CredentialSelection,
        credential_id: Vec<u8>,
        rp_id: &str,
        client_data_hash: Vec<u8>,
        user_verified: bool,
    ) -> Result<Assertion> {
        let vaults = self.lock();
        let (vault, item) = selection.current(&vaults)?;
        let ItemKind::Login(login) = item.kind else {
            return Err(FfiError::NotFound);
        };
        let passkey = login
            .passkeys
            .iter()
            .find(|p| {
                p.credential_id == credential_id
                    && p.rp_id == rp_id
                    && p.user_name == selection.username
            })
            .ok_or(FfiError::NotFound)?;
        let out = rs_pass_passkey::get_with_client_hash(
            rp_id,
            &client_data_hash,
            passkey,
            user_verified,
        )?;
        filled(vault, item.id);
        Ok(Assertion {
            credential_id: out.credential_id,
            authenticator_data: out.authenticator_data,
            signature: out.signature,
            user_handle: out.user_handle,
        })
    }

    /// Refresh OS identities after unlock, including passkeys without a website.
    /// The caller clears the OS store instead if suggestions are disabled on the device.
    ///
    /// # Errors
    /// A vault cannot be read or verified.
    pub fn identities(&self) -> Result<Vec<crate::Identity>> {
        use crate::CredentialKind;
        let mut all = Vec::new();
        for v in self.lock().iter() {
            all.extend(
                v.quicktype_identities()?
                    .into_iter()
                    .map(|i| crate::Identity {
                        vault_id: v.id().to_string(),
                        item_id: i.item.to_string(),
                        kind: if i.time_code {
                            CredentialKind::OneTimeCode
                        } else if i.credential_id.is_some() {
                            CredentialKind::Passkey
                        } else {
                            CredentialKind::Password
                        },
                        service: i.service,
                        username: i.username,
                        credential_id: i.credential_id.unwrap_or_default(),
                        user_handle: i.user_handle,
                    }),
            );
        }
        Ok(all)
    }

    /// Re-seal the locked index of every open vault under `suggest_key`.
    ///
    /// # Errors
    /// [`FfiError::Invalid`] for a malformed key; [`FfiError::Storage`].
    pub fn seal_locked_index(&self, suggest_key: Vec<u8>) -> Result<()> {
        let key = crate::suggest_key(suggest_key)?;
        for vault in self.lock().iter() {
            vault.store_locked_index(&self.data_dir, &key)?;
        }
        Ok(())
    }
}

impl UnlockedAccount {
    fn open(data_dir: PathBuf, kek: &Kek) -> Result<Self> {
        let personal = crate::personal_id(&data_dir)?;
        if personal.is_some() {
            Vault::verify_account_key(&data_dir.join("vault.rspass"), kek)?;
        }
        let files = rs_pass_vault::vaults_in(&data_dir)?;
        let vaults: Vec<Vault> =
            rs_pass_vault::each_vault(files, |f| Vault::unlock_with_key(&f.path, kek))
                .into_iter()
                .filter_map(Result::ok)
                .collect();
        if vaults.is_empty() {
            let hidden = rs_pass_vault::travel::hidden(&data_dir)?;
            if !personal.is_some_and(|id| hidden.contains(&id)) {
                return Err(FfiError::WrongKey);
            }
        }
        if crate::personal_id(&data_dir)? != personal {
            return Err(FfiError::NotFound);
        }
        Ok(Self {
            data_dir,
            personal,
            vaults: Mutex::new(vaults),
            upgrade: Mutex::new(None),
        })
    }

    fn current_profile(&self) -> bool {
        crate::personal_id(&self.data_dir).ok() == Some(self.personal)
    }

    pub(crate) fn lock(&self) -> MutexGuard<'_, Vec<Vault>> {
        // A panic while holding the lock leaves the vaults readable; reads stay consistent.
        let mut vaults = self
            .vaults
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if !self.current_profile() {
            vaults.clear();
            self.replace_upgrade(None);
            return vaults;
        }
        match rs_pass_vault::travel::hidden(&self.data_dir) {
            Ok(hidden) => vaults.retain(|vault| !hidden.contains(&vault.id())),
            Err(_) => vaults.clear(),
        }
        vaults
    }
}

pub(crate) fn filled(vault: &Vault, id: rs_pass_model::ItemId) {
    vault.record_activity(
        rs_pass_vault::ActivityAction::Filled,
        rs_pass_vault::ActivitySource::MobileAutofill,
        id,
    );
}
