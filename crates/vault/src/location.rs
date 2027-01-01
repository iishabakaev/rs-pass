//! Default per-user locations, shared by CLI and desktop.

use std::path::PathBuf;

pub use rs_pass_location::default_data_dir;

/// Vault file used when no path is given.
#[must_use]
pub fn default_path() -> Option<PathBuf> {
    default_data_dir().map(|d| d.join("vault.rspass"))
}

/// Directory of [`crate::FileSecretKeyStore`] when no OS credential store is used.
/// Independent of the vault path, so one key store serves vaults anywhere.
#[must_use]
pub fn default_key_dir() -> Option<PathBuf> {
    default_data_dir().map(|d| d.join("keys"))
}
