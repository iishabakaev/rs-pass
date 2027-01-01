//! Move an item with its history to another vault (`docs/product/sharing.md` § Vaults of an
//! account).

use rs_pass_model::ItemId;

use crate::local::LOCAL_MAX;
use crate::record::SignedRecord;
use crate::session::observe;
use crate::{Error, Result, Vault};

impl Vault {
    /// Move item `id` into `target` with every revision, re-sealed under `target`'s keys as
    /// its records; here the item is purged (tombstone, syncs like a purge). Keeps the id,
    /// unless `target` once purged it (purges are final there): then a new id. Returns the
    /// id in `target`. Both vaults must be writable for this account.
    ///
    /// # Errors
    /// [`Error::NotFound`] for an unknown or purged item; [`Error::ItemExists`] if `target`
    /// already has `id`; [`Error::ReadOnly`] / [`Error::NotMember`]; storage and crypto errors.
    pub fn move_item(&mut self, id: ItemId, target: &mut Vault) -> Result<ItemId> {
        Ok(self.move_items(&[id], target)?[0])
    }

    /// Move all items with history. Each file commits once, destination first.
    ///
    /// # Errors
    /// As for [`Self::move_item`]. If only the destination committed, retry with
    /// unchanged histories to complete the source removal.
    pub fn move_items(&mut self, ids: &[ItemId], target: &mut Vault) -> Result<Vec<ItemId>> {
        if target.id() == self.id() {
            return Ok(ids.to_vec());
        }
        self.check_writable()?;
        self.check_known(ids)?;
        target.begin_write()?;
        let staged = target.stage_moves(self, ids);
        let moves = match staged {
            Ok(moves) => moves,
            Err(error) => return target.finish_write(Err(error)),
        };
        self.complete_move(target, &moves)?;
        // Receipts are only needed across a failed source commit. Cleanup is
        // best effort and must not turn a completed move into a reported failure.
        if target.begin_write().is_ok() {
            let result = moves
                .iter()
                .flat_map(|entry| &entry.receipts)
                .try_for_each(|name| target.local_remove(name));
            let _ = target.finish_write(result);
        }
        Ok(moves.into_iter().map(|entry| entry.destination).collect())
    }

    fn stage_moves(&mut self, source: &Vault, ids: &[ItemId]) -> Result<Vec<Pending>> {
        self.check_writable()?;
        ids.iter()
            .map(|&id| {
                let records = source.records(id)?;
                if records.is_empty() || records.iter().any(|r| r.record.deleted) {
                    return Err(Error::NotFound(id));
                }
                let name = format!("move/{}/{id}", source.id());
                let original = signatures(&records);
                let receipt = self.local_get(&name)?;
                let destination = if let Some(receipt) = &receipt {
                    let (bytes, _) = receipt.split_at_checked(16).ok_or(Error::Format)?;
                    ItemId::from_bytes(bytes.try_into().map_err(|_| Error::Format)?)
                } else {
                    source.copy_records(id, self, &records)?
                };
                let receipts =
                    self.check_or_save_receipt(&name, destination, &original, receipt.as_deref())?;
                Ok(Pending {
                    id,
                    destination,
                    original,
                    receipts,
                })
            })
            .collect()
    }

    /// Keep a one-blob receipt byte-for-byte compatible. Larger histories use
    /// numbered continuations, sealed in the same transaction. The first page
    /// binds their total size so a shorter history cannot match a prefix.
    fn check_or_save_receipt(
        &mut self,
        name: &str,
        id: ItemId,
        original: &[u8],
        saved: Option<&[u8]>,
    ) -> Result<Vec<String>> {
        let records = self.records(id)?;
        let copied = signatures(&records);
        if copied.len() != original.len() || records.iter().any(|r| r.record.deleted) {
            return Err(Error::ItemExists(id));
        }
        let mut bytes = id.as_bytes().to_vec();
        if bytes.len() + original.len() + copied.len() > LOCAL_MAX {
            bytes.push(1);
            bytes.extend_from_slice(
                &u64::try_from(original.len())
                    .map_err(|_| Error::Format)?
                    .to_be_bytes(),
            );
        }
        bytes.extend_from_slice(original);
        bytes.extend_from_slice(&copied);
        let mut names = Vec::new();
        for (page, chunk) in bytes.chunks(LOCAL_MAX).enumerate() {
            let key = if page == 0 {
                name.to_owned()
            } else {
                format!("{name}/{page}")
            };
            if let Some(first) = saved {
                let matches = if page == 0 {
                    first == chunk
                } else {
                    self.local_get(&key)?.as_deref() == Some(chunk)
                };
                if !matches {
                    return Err(Error::ItemExists(id));
                }
            } else {
                self.local_put(&key, chunk)?;
            }
            names.push(key);
        }
        let latest = records.first().ok_or(Error::NotFound(id))?;
        self.clock = self.clock.max(latest.record.hlc);
        self.index.insert(latest.open_index(&self.keys)?);
        Ok(names)
    }

    fn complete_move(&mut self, target: &mut Vault, moves: &[Pending]) -> Result<()> {
        if let Err(error) = self.begin_write() {
            return target.finish_write(Err(error));
        }
        let result = self.remove_originals(moves);
        let committed = target.finish_write(result);
        self.finish_write(committed)
    }

    fn remove_originals(&mut self, moves: &[Pending]) -> Result<()> {
        self.check_writable()?;
        for entry in moves {
            let id = entry.id;
            let current = self.records(id)?;
            if signatures(&current) != entry.original {
                return Err(Error::Io {
                    op: "move",
                    source: std::io::Error::other("source changed during move"),
                });
            }
            self.clock = self.clock.max(current[0].record.hlc);
            self.delete_history(id)?;
        }
        Ok(())
    }

    pub(crate) fn copy_item(&self, id: ItemId, target: &mut Vault) -> Result<ItemId> {
        self.copy_records(id, target, &self.records(id)?)
    }

    fn copy_records(
        &self,
        id: ItemId,
        target: &mut Vault,
        records: &[SignedRecord],
    ) -> Result<ItemId> {
        let existing = target.records(id)?;
        if existing.iter().any(|r| !r.record.deleted) {
            return Err(Error::ItemExists(id));
        }
        let new_id = if existing.is_empty() {
            id
        } else {
            ItemId::new_random()
        };
        let mut previous: Option<rs_pass_model::Hlc> = None;
        for signed in records.iter().rev().filter(|s| !s.record.deleted) {
            let index = signed.open_index(&self.keys)?;
            let mut state = signed.open_state(&self.keys, &index)?;
            state.item.vault_id = target.id();
            state.item.id = new_id;
            state.rehome_hotp(target.author.device);
            let mut hlc = signed.record.hlc;
            if let Some(last) = previous
                && last >= hlc
            {
                hlc = last.tick(0);
            }
            previous = Some(hlc);
            target.clock = observe(target.clock, hlc);
            // Older vaults can have more rows than the current retention limit.
            // A transfer copies the complete history without creating a new edit.
            let copied = SignedRecord::seal(&target.keys, target.author, hlc, &state)?;
            crate::store::insert_row(target.store.conn(), &copied)?;
            target.index.insert(state.item.index_tier());
        }
        previous.map(|_| new_id).ok_or(Error::NotFound(id))
    }
}

struct Pending {
    id: ItemId,
    destination: ItemId,
    original: Vec<u8>,
    receipts: Vec<String>,
}

fn signatures(records: &[SignedRecord]) -> Vec<u8> {
    records
        .iter()
        .flat_map(|r| r.signature.to_bytes())
        .collect()
}

#[cfg(test)]
mod tests;
