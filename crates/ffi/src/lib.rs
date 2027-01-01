//! `UniFFI` bindings of the core for the mobile autofill providers (`docs/tech/mobile.md`
//! § Autofill providers). Kotlin and Swift do OS glue only; matching, decryption, signatures
//! and key checks run here. Ids cross as UUID strings.

mod counter_fields;
mod credential_exchange;
mod diagnostics;
mod generation;
mod locked;
mod otp;
mod passkey;
mod password_picker;
mod policy;
mod save;
mod suggest;
mod unlocked;

use std::path::Path;

use rs_pass_crypto::{Kek, SuggestKey};
use rs_pass_model::{ItemId, VaultId};
use zeroize::{Zeroize, Zeroizing};

pub use counter_fields::{ProviderCounterField, counter_code_destination};
pub use diagnostics::{autofill_failure_code, record_autofill_failure};
pub use generation::{
    PasswordSuggestionKind, SitePasswordSuggestion, generate_password_suggestion,
    generate_site_password_suggestions,
};
pub use locked::LockedAccount;
pub use otp::{CounterCode, OneTimeCode};
pub use passkey::{PasskeyCreation, PasskeyPlace, Registration};
pub use password_picker::PasswordPicker;
pub use policy::{biometric_unlock_allowed, biometric_unlock_failed};
pub use save::{LoginCheck, LoginSave, LoginUpdate, SaveAction, SaveVault};
pub use suggest::{CredentialKind, Identity, Suggestion, Target};
pub use unlocked::{Assertion, CredentialSelection, Login, UnlockedAccount};

uniffi::setup_scaffolding!();

/// Every error of the bindings. Messages never carry secrets.
#[derive(Debug, thiserror::Error, uniffi::Error)]
pub enum FfiError {
    /// Wrong suggest key, KEK or password; tampered key file.
    #[error("wrong key")]
    WrongKey,
    #[error("not found")]
    NotFound,
    /// The item does not match the requested target.
    #[error("item does not match the target")]
    NoMatch,
    #[error("invalid: {reason}")]
    Invalid { reason: String },
    #[error("storage: {reason}")]
    Storage { reason: String },
}

impl From<rs_pass_vault::Error> for FfiError {
    fn from(e: rs_pass_vault::Error) -> Self {
        use rs_pass_vault::Error as E;
        match e {
            E::Unlock => Self::WrongKey,
            E::NotFound(_) | E::TravelHidden => Self::NotFound,
            E::UrlMismatch => Self::NoMatch,
            E::Integrity(_) | E::Crypto(_) | E::Model(_) => Self::Invalid {
                reason: e.to_string(),
            },
            other => Self::Storage {
                reason: other.to_string(),
            },
        }
    }
}

impl From<rs_pass_passkey::Error> for FfiError {
    fn from(e: rs_pass_passkey::Error) -> Self {
        match e {
            rs_pass_passkey::Error::NotFound => Self::NotFound,
            other => Self::Invalid {
                reason: other.to_string(),
            },
        }
    }
}

type Result<T, E = FfiError> = core::result::Result<T, E>;

/// Vault file of the account, read without unlocking.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct VaultFile {
    pub vault_id: String,
    pub path: String,
    /// Local name (never synced).
    pub name: String,
}

/// Registrable HTTPS domain whose base-domain login rules cover a mobile web form.
#[uniffi::export]
#[must_use]
pub fn web_credential_domain(origin: &str) -> Option<String> {
    rs_pass_autofill::web_credential_domain(origin)
}

/// Anchor for native pending requests. Missing Personal never selects another file.
///
/// # Errors
/// A present but unreadable profile cannot be identified.
#[uniffi::export]
pub fn personal_vault_id(data_dir: &str) -> Result<Option<String>> {
    Ok(personal_id(Path::new(data_dir))?.map(|id| id.to_string()))
}

fn personal_id(dir: &Path) -> Result<Option<VaultId>> {
    let path = dir.join("vault.rspass");
    if matches!(path.try_exists(), Ok(false)) {
        return Ok(None);
    }
    Ok(Some(rs_pass_vault::Vault::peek_id(&path)?))
}

/// Vault ids and paths in `data_dir`, personal vault first.
///
/// # Errors
/// [`FfiError::Storage`] if the vault directory cannot be listed.
#[uniffi::export]
pub fn vault_files(data_dir: &str) -> Result<Vec<VaultFile>> {
    Ok(rs_pass_vault::vaults_in(Path::new(data_dir))?
        .into_iter()
        .map(|f| VaultFile {
            vault_id: f.id.to_string(),
            path: f.path.to_string_lossy().into_owned(),
            name: f.name,
        })
        .collect())
}

/// 32 key bytes from the host; the input is zeroized whatever the outcome.
fn key_bytes(mut bytes: Vec<u8>) -> Result<Zeroizing<[u8; 32]>> {
    let mut out = Zeroizing::new([0u8; 32]);
    let ok = bytes.len() == out.len();
    if ok {
        out.copy_from_slice(&bytes);
    }
    bytes.zeroize();
    ok.then_some(out).ok_or_else(|| FfiError::Invalid {
        reason: "key must be 32 bytes".into(),
    })
}

fn suggest_key(bytes: Vec<u8>) -> Result<SuggestKey> {
    Ok(SuggestKey::from_bytes(&key_bytes(bytes)?))
}

fn kek(bytes: Vec<u8>) -> Result<Kek> {
    Ok(Kek::from_bytes(&key_bytes(bytes)?))
}

fn vault_id(text: &str) -> Result<VaultId> {
    text.parse().map_err(|_| FfiError::Invalid {
        reason: "vault id".into(),
    })
}

fn item_id(text: &str) -> Result<ItemId> {
    text.parse().map_err(|_| FfiError::Invalid {
        reason: "item id".into(),
    })
}
