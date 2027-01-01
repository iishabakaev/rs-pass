//! One change applied to many items in one store transaction (`docs/product/desktop.md`
//! § Layout, multi-select).

use std::collections::HashSet;

use rs_pass_model::{IndexTier, ItemId};

use crate::{Error, Result, Vault};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BatchOp {
    Trash,
    /// Out of trash; items not in trash are skipped.
    Restore,
    SetFavorite(bool),
    AddTag(String),
    RemoveTag(String),
}

impl BatchOp {
    /// Whether applying it to the item with this index tier changes anything.
    fn changes(&self, tier: &IndexTier) -> bool {
        match self {
            Self::Trash => tier.deleted_at.is_none(),
            Self::Restore => tier.deleted_at.is_some(),
            Self::SetFavorite(on) => tier.favorite != *on,
            Self::AddTag(tag) => !tier.tags.contains(tag),
            Self::RemoveTag(tag) => tier.tags.contains(tag),
        }
    }
}

impl Vault {
    /// Applies `op` to every item of `ids`; all or nothing. Items it would not change get no
    /// new revision. Returns how many changed. A blank tag changes nothing.
    ///
    /// # Errors
    /// [`Error::NotFound`] for an id not in this vault (nothing is changed then);
    /// [`Error::ReadOnly`]; storage or crypto errors.
    pub fn apply_batch(&mut self, ids: &[ItemId], op: &BatchOp) -> Result<usize> {
        let op = match op {
            BatchOp::AddTag(tag) | BatchOp::RemoveTag(tag) if tag.trim().is_empty() => {
                return Ok(0);
            }
            BatchOp::AddTag(tag) => BatchOp::AddTag(tag.trim().to_owned()),
            BatchOp::RemoveTag(tag) => BatchOp::RemoveTag(tag.trim().to_owned()),
            other => other.clone(),
        };
        self.batch(|v| {
            v.check_writable()?;
            let selected = v.select_current(ids, |tier| op.changes(tier))?;
            for &id in &selected {
                v.apply_one(id, &op)?;
            }
            Ok(selected.len())
        })
    }

    /// Validate the whole selection before the first write or per-item event.
    pub(crate) fn select_current(
        &mut self,
        ids: &[ItemId],
        include: impl Fn(&IndexTier) -> bool,
    ) -> Result<Vec<ItemId>> {
        debug_assert!(!self.store.conn().is_autocommit());
        let mut seen = HashSet::new();
        let mut selected = Vec::new();
        for &id in ids {
            if seen.insert(id) && include(self.refresh_tier(id)?) {
                selected.push(id);
            }
        }
        Ok(selected)
    }

    pub(crate) fn refresh_tier(&mut self, id: ItemId) -> Result<&IndexTier> {
        let latest = self
            .latest(id)?
            .filter(|s| !s.record.deleted)
            .ok_or(Error::NotFound(id))?;
        self.index.insert(latest.open_index(&self.keys)?);
        self.index.get(id).ok_or(Error::NotFound(id))
    }

    fn apply_one(&mut self, id: ItemId, op: &BatchOp) -> Result<()> {
        match op {
            BatchOp::Trash => return self.trash(id),
            BatchOp::Restore => return self.restore(id),
            _ => {}
        }
        let mut item = self.get(id)?;
        match op {
            BatchOp::SetFavorite(on) => item.favorite = *on,
            BatchOp::AddTag(tag) => item.tags.push(tag.clone()),
            BatchOp::RemoveTag(tag) => item.tags.retain(|t| t != tag),
            BatchOp::Trash | BatchOp::Restore => {}
        }
        self.put(item)
    }

    pub(crate) fn check_known(&self, ids: &[ItemId]) -> Result<()> {
        match ids.iter().find(|&&id| self.index.get(id).is_none()) {
            Some(&id) => Err(Error::NotFound(id)),
            None => Ok(()),
        }
    }
}

impl Vault {
    /// Top-level only. Reserve the writer before checking mutable preconditions.
    pub(crate) fn begin_write(&self) -> Result<()> {
        self.store.begin_batch()
    }

    pub(crate) fn finish_write<T>(&mut self, result: Result<T>) -> Result<T> {
        let result = self.store.end_batch(result.is_ok()).and(result);
        if result.is_err() {
            self.rolled_back()?;
        }
        result
    }

    /// Reserve the writer once. An inner error can be handled by its caller
    /// without discarding earlier work in the outer transaction.
    pub(crate) fn batch<T>(&mut self, f: impl FnOnce(&mut Self) -> Result<T>) -> Result<T> {
        let clock = self.clock;
        let result = if self.store.conn().is_autocommit() {
            self.begin_write()?;
            let result = self.committed_head().and_then(|head| {
                self.clock = clock.max(head);
                f(self)
            });
            self.finish_write(result)
        } else {
            self.store.conn().execute_batch("SAVEPOINT batch")?;
            let result = f(self).and_then(|value| {
                self.store.conn().execute_batch("RELEASE batch")?;
                Ok(value)
            });
            if result.is_err() {
                if !self.store.conn().is_autocommit() {
                    self.store
                        .conn()
                        .execute_batch("ROLLBACK TO batch; RELEASE batch")?;
                }
                self.rolled_back()?;
            }
            result
        };
        if result.is_err() {
            self.clock = clock.max(self.clock);
        }
        result
    }
}

#[cfg(test)]
mod tests;
