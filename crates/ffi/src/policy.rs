//! Biometric unlock policy for the autofill unlock screens: the app's state file
//! (`rs_pass_vault::UnlockPolicy`), so app and extensions follow one rule and one clock.

use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use rs_pass_model::VaultId;
use rs_pass_vault::UnlockPolicy;

use crate::Result;

/// Biometric unlock of `vault_id` may be offered now: on in the app, some unlock (app or
/// autofill) within 14 days, no failure lockout, the password reminder not due.
///
/// # Errors
/// [`crate::FfiError::Invalid`] for a bad id; [`crate::FfiError::Storage`].
#[uniffi::export]
pub fn biometric_unlock_allowed(data_dir: &str, vault_id: &str) -> Result<bool> {
    let dir = Path::new(data_dir);
    let id = crate::vault_id(vault_id)?;
    Ok(crate::personal_id(dir)? == Some(id) && UnlockPolicy::new(dir).read()?.allows(id, now_ms()))
}

/// A failed biometric check in an autofill extension (not a cancelled prompt): counts toward
/// the app's limit, so autofill cannot be used to get around it.
///
/// # Errors
/// [`crate::FfiError::Invalid`] for a bad id; [`crate::FfiError::Storage`].
#[uniffi::export]
pub fn biometric_unlock_failed(data_dir: &str, vault_id: &str) -> Result<()> {
    let vault = crate::vault_id(vault_id)?;
    let dir = Path::new(data_dir);
    if crate::personal_id(dir)? != Some(vault) {
        return Err(crate::FfiError::NotFound);
    }
    UnlockPolicy::new(dir).update(|p| p.failed(vault))?;
    Ok(())
}

/// The account in `data_dir` was opened: restarts the 14 days (and the reminder after the
/// master password). Best effort: the unlock stands even if the state cannot be written.
pub(crate) fn unlocked(data_dir: &Path, personal: Option<VaultId>, by_password: bool) {
    let Some(id) = personal else {
        return;
    };
    if matches!(crate::personal_id(data_dir), Ok(Some(current)) if current == id) {
        let _ = UnlockPolicy::new(data_dir).update(|p| p.unlocked(id, by_password, now_ms()));
    }
}

pub(crate) fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
}
