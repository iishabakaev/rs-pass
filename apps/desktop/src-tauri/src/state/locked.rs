//! Desktop-only locked index access. The suggest key lives for one lock cycle, never on disk.

use std::path::{Path, PathBuf};

use rs_pass_crypto::{SuggestKey, SymmetricKey};
use rs_pass_vault::{LockedVault, vault_path_in};

use super::Account;
use crate::error::CommandResult;

pub(super) struct LockedIndexes {
    key: SuggestKey,
    paths: Vec<PathBuf>,
}

impl LockedIndexes {
    /// Called under the account lock, after its last edit and before dropping the vault keys.
    pub(super) fn capture(
        account: &Account,
        personal_path: &Path,
        data_dir: &Path,
    ) -> CommandResult<Self> {
        let key = SuggestKey::generate()?;
        let mut paths = Vec::new();
        for vault in account.vaults() {
            match vault.check_travel() {
                Ok(()) => {}
                Err(rs_pass_vault::Error::TravelHidden) => continue,
                Err(error) => return Err(error.into()),
            }
            vault.store_locked_index(data_dir, &key)?;
            if vault.suggest_while_locked()? {
                paths.push(if vault.id() == account.personal_id() {
                    personal_path.to_owned()
                } else {
                    vault_path_in(data_dir, vault.id())
                });
            }
        }
        Ok(Self { key, paths })
    }

    pub(super) fn open(&self, data_dir: &Path) -> CommandResult<Vec<LockedVault>> {
        self.paths
            .iter()
            .filter_map(|path| match LockedVault::open(path, data_dir, &self.key) {
                Err(rs_pass_vault::Error::TravelHidden) => None,
                result => Some(result.map_err(Into::into)),
            })
            .collect()
    }
}
