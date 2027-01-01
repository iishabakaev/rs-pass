//! Trash (`deleted_at`), restore and purge (`docs/product/item-types.md`).

use rs_pass_model::{ItemId, Timestamp};

use crate::record::SignedRecord;
use crate::session::now;
use crate::{Error, Result, Vault};

mod operation_log;

/// Trashed items are purged this long after `deleted_at`.
const RETENTION_MS: i64 = 30 * 24 * 60 * 60 * 1000;

impl Vault {
    /// Move to trash (sets `deleted_at`). Already trashed: no change.
    ///
    /// # Errors
    /// [`Error::NotFound`]; storage or crypto errors.
    pub fn trash(&mut self, id: ItemId) -> Result<()> {
        operation_log::run("trash", || {
            self.batch(|v| {
                v.check_travel()?;
                let (current, _) = v.current_state(id)?;
                if current.item.deleted_at.is_some() {
                    v.index.insert(current.item.index_tier());
                    return Ok(());
                }
                v.check_writable()?;
                let mut item = current.item.clone();
                item.deleted_at = Some(now());
                v.write_from(Some(current), item)
            })
        })
    }

    /// Take out of trash.
    ///
    /// # Errors
    /// [`Error::NotFound`], [`Error::NotTrashed`]; storage or crypto errors.
    pub fn restore(&mut self, id: ItemId) -> Result<()> {
        operation_log::run("restore", || {
            self.batch(|v| {
                v.check_travel()?;
                let (current, _) = v.current_state(id)?;
                let mut item = current.item.clone();
                if item.deleted_at.take().is_none() {
                    return Err(Error::NotTrashed(id));
                }
                v.check_writable()?;
                v.write_from(Some(current), item)
            })
        })
    }

    /// Delete item and history; leaves a tombstone [`rs_pass_model::Record`] for sync.
    ///
    /// # Errors
    /// [`Error::NotFound`]; [`Error::NotTrashed`] unless the item is in trash;
    /// [`Error::ReadOnly`], [`Error::NotMember`]; storage errors.
    pub fn purge(&mut self, id: ItemId) -> Result<()> {
        operation_log::run("purge", || self.batch(|v| v.purge_trashed(id)))
    }

    fn purge_trashed(&mut self, id: ItemId) -> Result<()> {
        self.check_travel()?;
        if self.refresh_tier(id)?.deleted_at.is_none() {
            return Err(Error::NotTrashed(id));
        }
        self.check_writable()?;
        self.delete_history(id)
    }

    pub(crate) fn delete_history(&mut self, id: ItemId) -> Result<()> {
        let hlc = self.tick();
        let tombstone = SignedRecord::tombstone(&self.keys, self.author, hlc, id)?;
        crate::store::purge(self.store.conn(), &tombstone)?;
        self.index.remove(id);
        let _ = self.forget_used(id);
        Ok(())
    }

    /// Purge every item of `ids` that is in trash ("Delete permanently" on a selection, "Empty
    /// trash"); items not in trash are skipped and repeated IDs count once. All or nothing.
    ///
    /// # Errors
    /// [`Error::NotFound`] for an id not in this vault (nothing is purged then);
    /// [`Error::ReadOnly`], [`Error::NotMember`]; storage errors.
    pub fn purge_many(&mut self, ids: &[ItemId]) -> Result<usize> {
        self.purge_selection(ids, None)
    }

    fn purge_selection(&mut self, ids: &[ItemId], cutoff: Option<i64>) -> Result<usize> {
        operation_log::run("purge_many", || {
            if ids.is_empty() {
                self.check_writable()?;
                return Ok(0);
            }
            self.batch(|v| v.purge_selected(ids, cutoff))
        })
    }

    fn purge_selected(&mut self, ids: &[ItemId], cutoff: Option<i64>) -> Result<usize> {
        self.check_writable()?;
        let selected = self.select_current(ids, |tier| {
            tier.deleted_at
                .is_some_and(|date| cutoff.is_none_or(|limit| date.0 < limit))
        })?;
        for &id in &selected {
            operation_log::run("purge", || self.delete_history(id))?;
        }
        Ok(selected.len())
    }

    /// Auto-purge: items trashed more than 30 days before `now`. Returns count. Call it after
    /// a sync round, or on unlock only if the vault syncs nowhere ([`Self::syncs`]): never
    /// before the first merge, or a restore made on another device meanwhile is lost. A
    /// member who may not write purges nothing; writers' tombstones arrive by sync.
    ///
    /// # Errors
    /// Storage errors.
    pub fn purge_expired(&mut self, now: Timestamp) -> Result<usize> {
        match self.check_writable() {
            Err(Error::ReadOnly | Error::NotMember) => return Ok(0),
            other => other?,
        }
        let cutoff = now.0.saturating_sub(RETENTION_MS);
        let expired = self.index.trashed_before(cutoff);
        self.purge_selection(&expired, Some(cutoff))
    }
}
