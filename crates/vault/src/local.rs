//! Device-local encrypted blobs of a vault file (caches such as website icons): sealed under
//! a key wrapped by the KEK, names stored as keyed hashes, never synced
//! (`docs/tech/crypto.md` § Key wrap).

use rs_pass_crypto::{Aad, LocalKey, SymmetricKey, open, seal, unwrap_key, wrap_key};
use rusqlite::OptionalExtension;
use secrecy::ExposeSecret;

use crate::store::set_meta;
use crate::{Error, Result, Vault};

const LOCAL_KEY: &str = "local_key";
/// Largest blob.
pub const LOCAL_MAX: usize = 32 * 1024;

impl Vault {
    fn local_key(&self) -> Result<LocalKey> {
        self.check_travel()?;
        let aad = Aad::local_key(self.id().as_bytes());
        if let Some(blob) = self.store.meta::<Vec<u8>>(LOCAL_KEY)? {
            return Ok(unwrap_key(&self.kek, &blob, &aad)?);
        }
        let key = LocalKey::generate()?;
        self.store.conn().execute(
            "INSERT OR IGNORE INTO meta (key, value) VALUES (?1, ?2)",
            rusqlite::params![LOCAL_KEY, wrap_key(&self.kek, &key, &aad)?],
        )?;
        let blob = self
            .store
            .meta::<Vec<u8>>(LOCAL_KEY)?
            .ok_or(Error::Format)?;
        Ok(unwrap_key(&self.kek, &blob, &aad)?)
    }

    /// The local key re-wrapped under `new_kek` (rekey), if one exists.
    pub(crate) fn rewrap_local(
        &self,
        tx: &rusqlite::Transaction<'_>,
        new_kek: &rs_pass_crypto::Kek,
    ) -> Result<()> {
        if self.store.meta::<Vec<u8>>(LOCAL_KEY)?.is_none() {
            return Ok(());
        }
        let key = self.local_key()?;
        let aad = Aad::local_key(self.id().as_bytes());
        set_meta(tx, LOCAL_KEY, &wrap_key(new_kek, &key, &aad)?)
    }

    /// Store `bytes` (≤ 32 KiB) under `name`, on this device only.
    ///
    /// # Errors
    /// [`Error::TooLarge`] beyond 32 KiB; storage and crypto errors.
    pub fn local_put(&mut self, name: &str, bytes: &[u8]) -> Result<()> {
        self.store_local(name, bytes)
    }

    pub(crate) fn store_local(&self, name: &str, bytes: &[u8]) -> Result<()> {
        if bytes.len() > LOCAL_MAX {
            return Err(Error::TooLarge(bytes.len()));
        }
        let key = self.local_key()?;
        let id = key.name_id(name.as_bytes())?;
        let sealed = seal(&key, bytes, &Aad::local_value(self.id().as_bytes(), &id))?;
        self.store.conn().execute(
            "INSERT INTO local_blobs (id, value) VALUES (?1, ?2)
             ON CONFLICT (id) DO UPDATE SET value = excluded.value",
            rusqlite::params![id, sealed],
        )?;
        Ok(())
    }

    /// # Errors
    /// Storage errors; [`Error::Crypto`] if a stored blob was tampered with.
    pub fn local_get(&self, name: &str) -> Result<Option<Vec<u8>>> {
        let key = self.local_key()?;
        let id = key.name_id(name.as_bytes())?;
        let sealed: Option<Vec<u8>> = self
            .store
            .conn()
            .query_row("SELECT value FROM local_blobs WHERE id = ?1", [id], |r| {
                r.get(0)
            })
            .optional()?;
        sealed
            .map(|b| {
                let plain = open(&key, &b, &Aad::local_value(self.id().as_bytes(), &id))?;
                Ok(plain.expose_secret().to_vec())
            })
            .transpose()
    }

    /// # Errors
    /// Storage errors.
    pub fn local_remove(&mut self, name: &str) -> Result<()> {
        let id = self.local_key()?.name_id(name.as_bytes())?;
        self.store
            .conn()
            .execute("DELETE FROM local_blobs WHERE id = ?1", [id])?;
        Ok(())
    }
}
