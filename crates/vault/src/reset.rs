//! Start over on a device whose master password is lost (`docs/product/desktop.md` § Forgot the
//! master password): the account's files move aside, nothing is deleted.

use std::path::{Path, PathBuf};

use rs_pass_model::Timestamp;

use crate::{Error, Result};

/// Moves the account at `vault_path` (the main vault and its V1 companions) and the
/// other vaults and locked indexes in `data_dir` into `data_dir/reset-<now ms>/`, which it
/// returns. Settings, browser pairing and keys in the OS key store stay; moving the files back
/// restores the account.
///
/// # Errors
/// A newer file format, an invalid path or an I/O failure. Files already
/// moved stay in the new folder.
pub fn set_aside(data_dir: &Path, vault_path: &Path, now: Timestamp) -> Result<PathBuf> {
    let io = |source: std::io::Error| Error::Io {
        op: "set account files aside",
        source,
    };
    let mut moving: Vec<PathBuf> = ["vaults", "locked"]
        .iter()
        .map(|d| data_dir.join(d))
        .collect();
    moving.extend(crate::account::account_files(vault_path, None)?);
    let target = data_dir.join(format!("reset-{}", now.0));
    std::fs::create_dir(&target).map_err(io)?;
    for path in moving.into_iter().filter(|p| p.exists()) {
        let Some(name) = path.file_name() else {
            continue;
        };
        std::fs::rename(&path, target.join(name)).map_err(io)?;
    }
    Ok(target)
}
