//! Prepare all local copies out of the profile's vault list. A copy failure cannot
//! strand the old siblings behind a Personal file that already uses the new key.

use std::path::{Path, PathBuf};

use rs_pass_crypto::SecretKey;
use rs_pass_vault::{Vault, vault_path_in};
use secrecy::SecretString;

use super::{Location, Old, set_aside};
use crate::error::{CommandResult, internal};
use crate::state::Session;

pub(super) fn join_personal(
    s: &Session,
    personal: Old,
    rest: &mut [Old],
    password: &SecretString,
    key: &SecretKey,
) -> CommandResult<Vault> {
    let dir = tempfile::tempdir_in(&s.data_dir).map_err(|e| internal(&e))?;
    let path = dir.path().join("vault.rspass");
    let joined = personal
        .location
        .join(personal.vault.id(), &path, password, key)?;
    let copies = stage_locals(s, &joined, rest, dir.path())?;
    drop((joined, personal.vault));
    let backup = set_aside(&personal.path)?;
    let mut placed = Vec::new();
    let result = (|| {
        for (src, dest) in &copies {
            std::fs::rename(src, dest).map_err(|e| internal(&e))?;
            placed.push((src, dest));
        }
        std::fs::rename(&path, &personal.path).map_err(|e| internal(&e))?;
        placed.push((&path, &personal.path));
        Ok(Vault::unlock(&personal.path, password, key)?)
    })();
    if result.is_err() {
        for (src, dest) in placed.into_iter().rev() {
            std::fs::rename(dest, src).map_err(|e| internal(&e))?;
        }
        std::fs::rename(backup, &personal.path).map_err(|e| internal(&e))?;
    }
    result
}

pub(super) fn stage_locals(
    s: &Session,
    account: &Vault,
    rest: &mut [Old],
    staging: &Path,
) -> CommandResult<Vec<(PathBuf, PathBuf)>> {
    let mut copies = Vec::new();
    for old in rest
        .iter_mut()
        .filter(|o| matches!(o.location, Location::Local))
    {
        let mut target = account.create_vault(account.kek(), staging, &old.vault.name()?)?;
        old.vault.rescue_local(&mut target)?;
        let dest = vault_path_in(&s.data_dir, target.id());
        std::fs::create_dir_all(s.data_dir.join("vaults")).map_err(|e| internal(&e))?;
        if dest.try_exists().map_err(|e| internal(&e))? {
            return Err(rs_pass_vault::Error::Exists(dest).into());
        }
        copies.push((vault_path_in(staging, target.id()), dest));
        old.location = Location::Rescued(target.id());
    }
    Ok(copies)
}
