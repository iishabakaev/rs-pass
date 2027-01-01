//! Created and modified times of every item, for sorting lists. Both are secret-tier fields
//! (`docs/product/item-types.md` § Field tiers): decrypted while unlocked and cached in memory
//! only, never on disk or in the index.

use std::collections::HashMap;
use std::sync::Arc;

use rs_pass_model::{ItemId, Timestamp};

use crate::{Result, Vault};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ItemTimes {
    pub created: Timestamp,
    pub modified: Timestamp,
}

impl Vault {
    /// Times of every item (trash included), shared with the cache (no copy per call). The
    /// first call after unlock opens the latest records that unlock already read and verified,
    /// in parallel; later calls refresh only items changed since. Dropped with the vault (lock).
    ///
    /// # Errors
    /// Storage or crypto errors.
    pub fn times(&mut self) -> Result<Arc<HashMap<ItemId, ItemTimes>>> {
        let changed = self.index.take_changed();
        let mut cache = match self.times.take() {
            Some(cache) => cache,
            None => Arc::new(self.all_times()?),
        };
        let map = Arc::make_mut(&mut cache);
        for id in changed {
            map.remove(&id);
            if let Some(times) = self.latest_times(id)? {
                map.insert(id, times);
            }
        }
        map.retain(|id, _| self.index.get(*id).is_some());
        self.times = Some(Arc::clone(&cache));
        Ok(cache)
    }

    /// Times from the records [`Vault::load_index`] kept (re-read if gone).
    fn all_times(&mut self) -> Result<HashMap<ItemId, ItemTimes>> {
        let latest = match self.unopened.take() {
            Some(latest) => latest,
            None => self.store.latest(self.id())?,
        };
        let (keys, index) = (&self.keys, &self.index);
        let parts = crate::parallel::chunks(&latest, |chunk| {
            let mut out = HashMap::with_capacity(chunk.len());
            for signed in chunk {
                let Some(tier) = index.get(signed.record.id) else {
                    continue;
                };
                out.insert(signed.record.id, of(&signed.open_item(keys, tier)?));
            }
            Ok(out)
        })?;
        Ok(parts.into_iter().flatten().collect())
    }

    fn latest_times(&self, id: ItemId) -> Result<Option<ItemTimes>> {
        let Some(index) = self.index.get(id) else {
            return Ok(None);
        };
        let Some(latest) = self.store.latest_of(self.id(), id)? else {
            return Ok(None);
        };
        if latest.record.deleted {
            return Ok(None);
        }
        Ok(Some(of(&latest.open_item(&self.keys, index)?)))
    }
}

fn of(item: &rs_pass_model::Item) -> ItemTimes {
    ItemTimes {
        created: item.created,
        modified: item.modified,
    }
}
