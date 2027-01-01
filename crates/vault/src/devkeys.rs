//! Data keys of dev-secret files (`docs/tech/crypto.md` § Dev secret files): wrapped by this
//! vault's key (with its key epoch) or HPKE-addressed to the vault user.

use rs_pass_crypto::{Aad, DataKey, UserPublicKey, open_data_key, unwrap_key, wrap_key};
use rs_pass_model::VaultId;

use crate::{Error, Result, Vault};

impl Vault {
    /// Key epoch currently in use.
    #[must_use]
    pub fn key_epoch(&self) -> u32 {
        self.header.epoch()
    }

    /// Wrap a file's data key under the current vault key. Returns the epoch used.
    ///
    /// # Errors
    /// Crypto errors.
    pub fn wrap_data_key(&self, key: &DataKey, file_id: &[u8; 16]) -> Result<(u32, Vec<u8>)> {
        let aad = Aad::data_key_vault(self.id().as_bytes(), file_id);
        Ok((self.key_epoch(), wrap_key(&self.keys.vault, key, &aad)?))
    }

    /// Unwrap a data key wrapped by this vault at `epoch` (current or retired).
    ///
    /// # Errors
    /// [`Error::Integrity`]-free: a wrong vault or tampered blob gives a crypto error.
    pub fn unwrap_data_key(
        &self,
        vault: VaultId,
        epoch: u32,
        blob: &[u8],
        file_id: &[u8; 16],
    ) -> Result<DataKey> {
        if vault != self.id() {
            return Err(Error::FolderMismatch);
        }
        let aad = Aad::data_key_vault(vault.as_bytes(), file_id);
        let key = if epoch == self.key_epoch() {
            &self.keys.vault
        } else {
            &self
                .keys
                .retired
                .iter()
                .find(|r| r.epoch == epoch)
                .ok_or(Error::Crypto(rs_pass_crypto::Error::Decrypt))?
                .vault
        };
        Ok(unwrap_key(key, blob, &aad)?)
    }

    /// Open a data key HPKE-addressed to this vault's user.
    ///
    /// # Errors
    /// Crypto errors if not addressed to this user or tampered.
    pub fn open_user_data_key(&self, blob: &[u8], file_id: &[u8; 16]) -> Result<DataKey> {
        Ok(open_data_key(&self.keys.user, blob, file_id)?)
    }

    /// Public key others use to add this user as a dev-secret recipient.
    ///
    /// # Errors
    /// Crypto errors on a damaged keyset.
    pub fn user_public_key(&self) -> Result<UserPublicKey> {
        Ok(self.keys.user.public_key()?)
    }
}
