//! When this device last used each item (copied, revealed, filled), for "Recently used".
//! Device-local only: one blob under the local key, never synced and never in the index
//! (`docs/tech/sync.md` § Local store).

use std::collections::HashMap;

use minicbor::{Decode, Encode};
use rs_pass_model::{ItemId, Timestamp};

use crate::{Error, Result, Vault};

const BLOB: &str = "last_used";
/// Entries kept (newest); fits the local blob limit.
pub const LAST_USED_MAX: usize = 500;

#[derive(Debug, Clone, Copy, Encode, Decode)]
struct Used {
    #[n(0)]
    id: ItemId,
    #[n(1)]
    at: Timestamp,
}

impl Vault {
    /// Records a use of `id` at `at`. Keeps the newest [`LAST_USED_MAX`] entries.
    ///
    /// # Errors
    /// Storage or crypto errors.
    pub fn mark_used(&mut self, id: ItemId, at: Timestamp) -> Result<()> {
        let mut entries = self.used_entries()?;
        entries.retain(|u| u.id != id && self.index.get(u.id).is_some());
        entries.push(Used { id, at });
        entries.sort_by_key(|u| core::cmp::Reverse(u.at));
        entries.truncate(LAST_USED_MAX);
        self.write_used(&entries)
    }

    /// Last use per item on this device; items never used here are absent.
    ///
    /// # Errors
    /// Storage or crypto errors.
    pub fn last_used(&self) -> Result<HashMap<ItemId, Timestamp>> {
        Ok(self
            .used_entries()?
            .into_iter()
            .filter(|u| self.index.get(u.id).is_some())
            .map(|u| (u.id, u.at))
            .collect())
    }

    /// Drops `id` (purged or moved away).
    pub(crate) fn forget_used(&mut self, id: ItemId) -> Result<()> {
        let mut entries = self.used_entries()?;
        let before = entries.len();
        entries.retain(|u| u.id != id);
        if entries.len() == before {
            return Ok(());
        }
        self.write_used(&entries)
    }

    fn used_entries(&self) -> Result<Vec<Used>> {
        // A blob that does not decode (older or damaged) starts over: it is only a hint.
        Ok(self
            .local_get(BLOB)?
            .and_then(|bytes| minicbor::decode(&bytes).ok())
            .unwrap_or_default())
    }

    fn write_used(&mut self, entries: &[Used]) -> Result<()> {
        let bytes = minicbor::to_vec(entries).map_err(|_| Error::Io {
            op: "encode last used",
            source: std::io::ErrorKind::InvalidData.into(),
        })?;
        self.local_put(BLOB, &bytes)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn full_list_fits_a_local_blob() {
        let entries: Vec<Used> = (0..LAST_USED_MAX)
            .map(|i| Used {
                id: ItemId::new_random(),
                at: Timestamp(i64::MAX - i64::try_from(i).unwrap_or_default()),
            })
            .collect();
        let bytes = minicbor::to_vec(&entries).map_or(usize::MAX, |b| b.len());
        assert!(bytes <= crate::local::LOCAL_MAX, "{bytes}");
    }
}
