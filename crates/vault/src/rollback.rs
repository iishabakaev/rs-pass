//! Rollback guard: the vault file must never go back behind the highest record clock this
//! device has seen (`docs/tech/sync.md` § Local store).

use rs_pass_model::{Hlc, ItemId};

use crate::{Error, Result, SecretKeyStore, Vault};

const PURGE_HEAD: &str = "sync.purge_head";

/// Store kept by the unlocked vault to persist the head on lock.
pub(crate) struct HeadGuard(pub(crate) Box<dyn SecretKeyStore + Send + Sync>);

impl core::fmt::Debug for HeadGuard {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("HeadGuard")
    }
}

impl Vault {
    /// An older tombstone can replace the highest record in the file. Keep
    /// the receive clock in the same transaction, bound to that tombstone.
    pub(crate) fn remember_purge(&self, id: ItemId) -> Result<()> {
        debug_assert!(!self.store.conn().is_autocommit());
        let bytes = minicbor::to_vec((id, self.clock)).map_err(|_| Error::Format)?;
        self.store_local(PURGE_HEAD, &bytes)?;
        // Avoid allocating a local key on read in vaults with no such purge.
        crate::store::set_meta(self.store.conn(), PURGE_HEAD, &true)
    }

    pub(crate) fn committed_head(&self) -> Result<Hlc> {
        let records = self.store.max_hlc()?;
        if !self.store.meta::<bool>(PURGE_HEAD)?.unwrap_or(false) {
            return Ok(records);
        }
        let bytes = self.local_get(PURGE_HEAD)?.ok_or(Error::Format)?;
        let (id, head): (ItemId, Hlc) = minicbor::decode(&bytes).map_err(|_| Error::Format)?;
        if !self.latest(id)?.is_some_and(|s| s.record.deleted) {
            return Err(Error::Integrity(id));
        }
        Ok(records.max(head))
    }

    /// Check the vault against the head recorded outside the file (OS credential store or
    /// key dir next to the Secret Key), then keep `store` to advance the head on sync and lock.
    /// `accept` adopts an older file on purpose (restored backup); sync afterwards to pull
    /// newer records back from the folder.
    ///
    /// # Errors
    /// [`Error::Rollback`] if the file's committed head is older than the recorded head and
    /// `accept` is false; key store errors.
    pub fn guard_rollback(
        &mut self,
        store: Box<dyn SecretKeyStore + Send + Sync>,
        accept: bool,
    ) -> Result<()> {
        let found = self.committed_head()?;
        let stored = store.load_head(self.id())?;
        if let Some(stored) = stored.filter(|s| *s > found && !accept) {
            return Err(Error::Rollback { stored, found });
        }
        store.save_head(self.id(), found)?;
        self.head = Some(HeadGuard(store));
        Ok(())
    }

    /// Record the current head (after sync; on drop). Never lowers it.
    pub(crate) fn save_head(&self) -> Result<()> {
        let Some(guard) = &self.head else {
            return Ok(());
        };
        let current = self.committed_head()?;
        let stored = guard.0.load_head(self.id())?.unwrap_or_default();
        if current > stored {
            guard.0.save_head(self.id(), current)?;
        }
        Ok(())
    }
}

impl Drop for Vault {
    fn drop(&mut self) {
        let _ = self.save_head();
    }
}

/// Text form for errors and docs.
pub(crate) fn show(hlc: Hlc) -> String {
    format!("{}.{}", hlc.wall_ms(), hlc.counter())
}
