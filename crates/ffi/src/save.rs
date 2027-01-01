//! Saving logins from the OS save offer (iOS 26.2): the shared save-login rules
//! (`Vault::review_login`, `docs/tech/browser-extension.md` § Saving logins).

use rs_pass_model::VaultId;
use rs_pass_vault::{ActivityAction, ActivitySource, LoginMatch, Vault};
use zeroize::Zeroizing;

use crate::unlocked::UnlockedAccount;
use crate::{FfiError, Result};

/// What to do with a submitted login.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum SaveAction {
    /// No login for this site and username: save a new one.
    Save,
    /// A login for this site and username with another password: update it.
    Update,
    /// Already stored as typed, or only in vaults this account cannot write.
    None,
}

/// Vault a new login can go to.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct SaveVault {
    pub vault_id: String,
    /// Local name (never synced); empty if unnamed.
    pub name: String,
    pub personal: bool,
}

/// [`UnlockedAccount::login_check`] result.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct LoginCheck {
    pub action: SaveAction,
    /// Vault and item to update, and the item's title (`Update` only).
    pub vault_id: Option<String>,
    pub item_id: Option<String>,
    pub title: Option<String>,
    /// Opaque version of the Update shown to the user.
    pub revision: Option<String>,
    /// Writable vaults, personal first (`Save` only).
    pub vaults: Vec<SaveVault>,
}

/// The exact Update selected during review, including across a second unlock.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct LoginUpdate {
    pub item_id: String,
    pub revision: String,
}

/// A matching pair stored during confirmation is a success without a write.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct LoginSave {
    pub item_id: String,
    pub changed: bool,
}

#[uniffi::export]
impl UnlockedAccount {
    /// [`Vault::review_login`] over every vault; `Save` lists the writable vaults.
    ///
    /// # Errors
    /// [`FfiError::Invalid`] for an empty password; [`FfiError::Storage`].
    pub fn login_check(&self, url: &str, username: &str, password: String) -> Result<LoginCheck> {
        let password = Zeroizing::new(password);
        if password.is_empty() {
            return Err(invalid("empty password"));
        }
        let vaults = self.lock();
        let empty = |action| LoginCheck {
            action,
            vault_id: None,
            item_id: None,
            title: None,
            revision: None,
            vaults: Vec::new(),
        };
        let (decision, revision) = Vault::review_login(&vaults, url, username, &password)?;
        Ok(match decision {
            LoginMatch::Stored => empty(SaveAction::None),
            LoginMatch::Update { vault, item, title } => LoginCheck {
                vault_id: Some(vault.to_string()),
                item_id: Some(item.to_string()),
                title: Some(title),
                revision,
                ..empty(SaveAction::Update)
            },
            LoginMatch::New => {
                let targets = self.writable_vaults(&vaults);
                if targets.is_empty() {
                    empty(SaveAction::None)
                } else {
                    LoginCheck {
                        vaults: targets,
                        ..empty(SaveAction::Save)
                    }
                }
            }
        })
    }

    /// Save a new login or confirm the reviewed Update. Only a new login can
    /// omit the destination to request Personal. Never refresh the review on behalf of the user.
    ///
    /// # Errors
    /// [`FfiError::NotFound`] requests a new review. [`FfiError::NoMatch`] rejects
    /// an incompatible URL. Invalid input, write and storage errors are propagated.
    #[expect(
        clippy::needless_pass_by_value,
        reason = "UniFFI passes optional records and strings by value"
    )]
    pub fn login_save(
        &self,
        url: &str,
        username: &str,
        password: String,
        title: Option<String>,
        vault_id: Option<String>,
        update: Option<LoginUpdate>,
    ) -> Result<LoginSave> {
        let password = Zeroizing::new(password);
        if password.is_empty() {
            return Err(invalid("empty password"));
        }
        let reviewed = match &update {
            Some(u) if vault_id.is_some() && !u.revision.is_empty() => {
                Some((crate::item_id(&u.item_id)?, u.revision.as_str()))
            }
            Some(_) => return Err(FfiError::NotFound),
            None => None,
        };
        let mut vaults = self.lock();
        let id = self.destination_id(&vaults, vault_id.as_deref())?;
        let (item, changed) = Vault::save_submitted_login(
            &mut vaults,
            id,
            url,
            username,
            &password,
            title.as_deref(),
            reviewed,
        )?;
        if changed {
            let action = if reviewed.is_some() {
                ActivityAction::Edited
            } else {
                ActivityAction::Created
            };
            if let Some(v) = vaults.iter().find(|v| v.id() == id) {
                v.record_activity(action, ActivitySource::MobileAutofill, item);
            }
        }
        Ok(LoginSave {
            item_id: item.to_string(),
            changed,
        })
    }
}

impl UnlockedAccount {
    pub(crate) fn destination_id(
        &self,
        vaults: &[Vault],
        requested: Option<&str>,
    ) -> Result<VaultId> {
        let id = requested
            .map(crate::vault_id)
            .transpose()?
            .or(self.personal)
            .ok_or(FfiError::NotFound)?;
        vaults
            .iter()
            .any(|v| v.id() == id && v.writable())
            .then_some(id)
            .ok_or(FfiError::NotFound)
    }

    pub(crate) fn writable_vaults(&self, vaults: &[Vault]) -> Vec<SaveVault> {
        vaults
            .iter()
            .filter(|v| v.writable())
            .map(|v| SaveVault {
                vault_id: v.id().to_string(),
                name: v.name().unwrap_or_default(),
                personal: Some(v.id()) == self.personal,
            })
            .collect()
    }
}

fn invalid(reason: &str) -> FfiError {
    FfiError::Invalid {
        reason: reason.into(),
    }
}
