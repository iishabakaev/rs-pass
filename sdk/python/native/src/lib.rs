//! Read-only SDK for a service account. Signing, membership checks and decryption use
//! the same Rust implementation as the CLI. The native library never returns a vault key.

use std::collections::{HashMap, hash_map::Entry};
use std::sync::{Mutex, PoisonError};

use rs_pass_model::VaultId;
use rs_pass_vault::{ServiceAccount, Vault};
use zeroize::Zeroizing;

uniffi::setup_scaffolding!();

#[derive(Debug, thiserror::Error, uniffi::Error)]
pub enum DirectError {
    #[error("invalid service account token")]
    Token,
    #[error("invalid or unavailable field reference")]
    Reference,
    #[error("relay synchronization failed")]
    Sync,
    #[error("service client is closed")]
    Closed,
}

struct Session {
    account: ServiceAccount,
    vaults: HashMap<VaultId, Vault>,
    // Dropped after all SQLite handles close (including on Windows).
    directory: tempfile::TempDir,
}

/// Synchronous reads. Close waits for any admitted read, removes the encrypted caches
/// and releases the service account. A new read rechecks the relay before using a value.
#[derive(uniffi::Object)]
pub struct DirectReader(Mutex<Option<Session>>);

impl core::fmt::Debug for DirectReader {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("DirectReader").finish_non_exhaustive()
    }
}

#[uniffi::export]
impl DirectReader {
    /// # Errors
    /// [`DirectError::Token`] for an invalid token, [`DirectError::Sync`] for cache creation.
    #[uniffi::constructor]
    pub fn new(token: String) -> Result<Self, DirectError> {
        let token = Zeroizing::new(token);
        if token.len() > 1024 * 1024 {
            return Err(DirectError::Token);
        }
        let account = ServiceAccount::parse(&token).map_err(|_| DirectError::Token)?;
        let mut temp = tempfile::Builder::new();
        temp.prefix("rs-pass-direct-");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            temp.permissions(std::fs::Permissions::from_mode(0o700));
        }
        let directory = temp.tempdir().map_err(|_| DirectError::Sync)?;
        Ok(Self(Mutex::new(Some(Session {
            account,
            vaults: HashMap::new(),
            directory,
        }))))
    }

    /// Read one stored scalar from an authorized vault. A title must match exactly once.
    ///
    /// # Errors
    /// [`DirectError::Reference`] for unavailable references, [`DirectError::Sync`] on
    /// network or verification failure, [`DirectError::Closed`] after close.
    pub fn read(&self, vault: &str, item: &str, field: &str) -> Result<String, DirectError> {
        let mut guard = self.0.lock().map_err(|_| DirectError::Sync)?;
        let session = guard.as_mut().ok_or(DirectError::Closed)?;
        let id = vault
            .parse::<VaultId>()
            .map_err(|_| DirectError::Reference)?;
        if !session.account.vaults().contains(&id)
            || item.is_empty()
            || field.is_empty()
            || item.len().saturating_add(field.len()) > 4096
        {
            return Err(DirectError::Reference);
        }
        let (vault, report) = match session.vaults.entry(id) {
            Entry::Vacant(slot) => {
                let (fresh, report) = session
                    .account
                    .open_with_report(id, session.directory.path())
                    .map_err(|_| DirectError::Sync)?;
                (slot.insert(fresh), report)
            }
            Entry::Occupied(slot) => {
                let vault = slot.into_mut();
                let report = vault.sync_now().map_err(|_| DirectError::Sync)?;
                (vault, report)
            }
        };
        if !report.errors.is_empty() {
            return Err(DirectError::Sync);
        }
        let mut value = vault
            .read_scalar(item, field, 16 * 1024 * 1024)
            .map_err(|_| DirectError::Sync)?
            .ok_or(DirectError::Reference)?;
        Ok(std::mem::take(&mut value))
    }

    pub fn close(&self) {
        drop(self.0.lock().unwrap_or_else(PoisonError::into_inner).take());
    }

    /// Vault identifiers carried by this token. Membership is checked on each read.
    ///
    /// # Errors
    /// [`DirectError::Closed`] after close, [`DirectError::Sync`] if a read panicked.
    pub fn vaults(&self) -> Result<Vec<String>, DirectError> {
        let guard = self.0.lock().map_err(|_| DirectError::Sync)?;
        let session = guard.as_ref().ok_or(DirectError::Closed)?;
        Ok(session
            .account
            .vaults()
            .iter()
            .map(ToString::to_string)
            .collect())
    }
}
