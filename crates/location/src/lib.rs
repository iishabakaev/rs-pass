//! Per-user data directory. Own crate so the native host gets it without the vault.

use std::path::PathBuf;

use directories::ProjectDirs;

/// Per-user data dir (`~/Library/Application Support/rs-pass`, `~/.local/share/rs-pass`,
/// `%APPDATA%\rs-pass\data`), or `RS_PASS_DATA_DIR` if set (tests, separate profiles);
/// `None` without a home directory.
#[must_use]
pub fn default_data_dir() -> Option<PathBuf> {
    if let Some(dir) = std::env::var_os("RS_PASS_DATA_DIR").filter(|d| !d.is_empty()) {
        return Some(PathBuf::from(dir));
    }
    ProjectDirs::from("", "", "rs-pass").map(|d| d.data_dir().to_path_buf())
}
