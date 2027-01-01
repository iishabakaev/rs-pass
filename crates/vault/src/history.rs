//! Item history: earlier records of an item, decrypted on demand.

use rs_pass_model::{Hlc, Item, ItemId, Timestamp};
use zeroize::Zeroizing;

use crate::session::now;
use crate::{Error, Result, Revision, Vault};

mod operation_log;

impl Vault {
    /// Earlier versions, newest first. Records that differ from the next newer
    /// one only in trash state or `modified` are skipped.
    ///
    /// # Errors
    /// [`Error::NotFound`]; [`Error::Integrity`] on tampering; storage errors.
    pub fn history(&self, id: ItemId) -> Result<Vec<Revision>> {
        Ok(self
            .history_with_ids(id)?
            .into_iter()
            .map(|(_, r)| r)
            .collect())
    }

    /// Listed versions with restore identifiers. Include the device on clock
    /// ties, even when the other record is current or hidden by filtering.
    ///
    /// # Errors
    /// As for [`Self::history`].
    pub fn history_with_ids(&self, id: ItemId) -> Result<Vec<(String, Revision)>> {
        operation_log::run("history", || {
            let records = self.records(id)?;
            let mut counts = std::collections::HashMap::new();
            for signed in &records {
                *counts.entry(signed.record.hlc).or_insert(0) += 1;
            }
            let mut records = records.into_iter();
            let current = records
                .next()
                .filter(|s| !s.record.deleted)
                .ok_or(Error::NotFound(id))?;
            let tier = current.open_index(&self.keys)?;
            let mut last = content(&mut current.open_item(&self.keys, &tier)?)?;
            let mut out = Vec::new();
            for signed in records.filter(|s| !s.record.deleted) {
                let mut item = signed.open_item(&self.keys, &signed.open_index(&self.keys)?)?;
                let bytes = content(&mut item)?;
                if bytes == last {
                    continue;
                }
                last = bytes;
                let hlc = signed.record.hlc;
                let base = format!("{}.{}", hlc.wall_ms(), hlc.counter());
                let token = if counts[&hlc] > 1 {
                    format!("{base}@{}", signed.record.device)
                } else {
                    base
                };
                out.push((
                    token,
                    Revision {
                        hlc,
                        device: signed.record.device,
                        item,
                    },
                ));
            }
            Ok(out)
        })
    }

    /// Make revision `hlc` the current version (current one becomes a revision).
    /// Trash state and `created` of the current version are kept.
    ///
    /// # Errors
    /// [`Error::NotFound`] if the item is missing, [`Error::RevisionNotFound`] if the revision.
    pub fn restore_revision(&mut self, id: ItemId, hlc: Hlc) -> Result<()> {
        self.restore_revision_from(id, hlc, None)
    }

    /// Restore the version authored by a specific device.
    ///
    /// # Errors
    /// As for [`Self::restore_revision`]. Missing or ambiguous versions fail closed.
    pub fn restore_revision_from(
        &mut self,
        id: ItemId,
        hlc: Hlc,
        device: Option<rs_pass_model::DeviceId>,
    ) -> Result<()> {
        operation_log::run("restore_revision", || {
            self.batch(|v| {
                v.check_writable()?;
                let (current, _) = v.current_state(id)?;
                let mut matching = v.records(id)?.into_iter().filter(|s| {
                    s.record.hlc == hlc
                        && !s.record.deleted
                        && device.is_none_or(|d| d == s.record.device)
                });
                let signed = matching
                    .next()
                    .filter(|_| matching.next().is_none())
                    .ok_or(Error::RevisionNotFound {
                        item: id,
                        revision: hlc,
                    })?;
                let mut item = signed.open_item(&v.keys, &signed.open_index(&v.keys)?)?;
                item.created = current.item.created;
                item.deleted_at = current.item.deleted_at;
                item.modified = now();
                v.write_from(Some(current), item)
            })
        })
    }
}

/// Encoded item without trash state and edit time, for comparing content; `item` is left
/// as it was.
fn content(item: &mut Item) -> Result<Zeroizing<Vec<u8>>> {
    let deleted_at = item.deleted_at.take();
    let modified = std::mem::replace(&mut item.modified, Timestamp(0));
    let bytes = item.secret_tier_cbor();
    item.deleted_at = deleted_at;
    item.modified = modified;
    Ok(bytes?)
}
