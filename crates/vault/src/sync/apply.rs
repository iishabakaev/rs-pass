//! Apply one verified remote record: store it, merge with the local state, purge on tombstone.

use rs_pass_sync_proto::{Entry, ItemState, Stamp, Verified, merge};

use super::{SyncConflict, SyncReport};
use crate::record::SignedRecord;
use crate::session::observe;
use crate::{Result, Vault};

impl Vault {
    /// `false` if the record was already known (idempotent re-delivery). The log read
    /// checked its signature by the author's certified key: no second check here.
    pub(super) fn apply(
        &mut self,
        signed: Verified<rs_pass_sync_proto::SignedRecord>,
        report: &mut SyncReport,
    ) -> Result<bool> {
        let remote = SignedRecord::from_proto(signed.into_inner());
        let r = &remote.record;
        if self.store.contains_record(&remote)? {
            return Ok(false);
        }
        self.clock = observe(self.clock, r.hlc);
        let local = self.latest(r.id)?;
        match (local, remote.record.deleted) {
            // Purged stays purged; nothing to keep.
            (Some(l), _) if l.record.deleted => {}
            (None, _) => self.adopt(&remote)?,
            (Some(local), true) => {
                // Every log or checkpoint is already in a writer transaction.
                debug_assert!(!self.store.conn().is_autocommit());
                crate::store::purge(self.store.conn(), &remote)?;
                if local.record.hlc >= remote.record.hlc {
                    self.remember_purge(remote.record.id)?;
                }
                self.index.remove(remote.record.id);
            }
            (Some(l), false) => self.merge_in(&l, &remote, report)?,
        }
        Ok(true)
    }

    /// First record of an item seen here.
    fn adopt(&mut self, remote: &SignedRecord) -> Result<()> {
        self.store.insert(remote)?;
        if !remote.record.deleted {
            self.index.insert(remote.open_index(&self.keys)?);
        }
        Ok(())
    }

    /// Keep the remote record (history), then make the merged state current: reuse the newest
    /// record if it already equals the merge, else write a merge record of our own.
    fn merge_in(
        &mut self,
        local: &SignedRecord,
        remote: &SignedRecord,
        report: &mut SyncReport,
    ) -> Result<()> {
        let local_state = local.open_state(&self.keys, &local.open_index(&self.keys)?)?;
        let remote_state = remote.open_state(&self.keys, &remote.open_index(&self.keys)?)?;
        self.store.insert(remote)?;
        let out = merge(
            &Entry::Live(Box::new(local_state.clone())),
            &Entry::Live(Box::new(remote_state.clone())),
        )?;
        let id = remote.record.id;
        report
            .conflicts
            .extend(out.conflicts.iter().map(|c| SyncConflict {
                item: id,
                secret: c.secret,
                displaced_hlc: c.displaced.hlc,
                displaced_device: c.displaced.device,
            }));
        let Entry::Live(merged) = out.entry else {
            return Ok(());
        };
        let stamp = |s: &SignedRecord| Stamp {
            hlc: s.record.hlc,
            device: s.record.device,
        };
        let newest: &ItemState = if stamp(remote) > stamp(local) {
            &remote_state
        } else {
            &local_state
        };
        if *merged.to_cbor()? == *newest.to_cbor()? {
            self.index.insert(newest.item.index_tier());
        } else {
            // Another local session can have signed the current revision since this
            // session opened. A merge must outrank both inputs, including HOTP handoffs.
            self.clock = self.clock.max(local.record.hlc);
            let hlc = self.tick();
            self.store_state(hlc, &merged)?;
            self.store.inherit_draft(local, self.author.device, hlc)?;
            report.merged += 1;
        }
        Ok(())
    }
}
