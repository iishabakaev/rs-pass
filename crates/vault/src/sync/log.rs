//! This device's log: cursors, pending and pushed own frames, recovery of a log ahead of
//! the local file (`docs/tech/sync.md` § Folder transport).

use std::collections::{BTreeMap, HashSet};

use rs_pass_model::DeviceId;
use rs_pass_sync_proto::{Cursor, DeviceCert, LogRead, Payload, Verified, append_frame};

use super::{OWN_CURSOR, PUSHED, SyncReport, cursor_key, round};
use crate::store::set_meta;
use crate::{Error, Result, Vault};

pub(super) fn encode_cursor(c: &Cursor) -> Vec<u8> {
    [c.seq.to_be_bytes().as_slice(), &c.hash].concat()
}

pub(super) fn decode_cursor(bytes: &[u8]) -> Option<Cursor> {
    let (seq, hash) = bytes.split_at_checked(8)?;
    Some(Cursor {
        seq: u64::from_be_bytes(seq.try_into().ok()?),
        hash: hash.try_into().ok()?,
    })
}

fn saved_cursor(conn: &rusqlite::Connection, key: &str) -> Result<Option<Cursor>> {
    use rusqlite::OptionalExtension as _;
    conn.prepare_cached("SELECT value FROM meta WHERE key=?1")?
        .query_row([key], |row| row.get::<_, Vec<u8>>(0))
        .optional()?
        .map(|bytes| decode_cursor(&bytes).ok_or(Error::Format))
        .transpose()
}

/// Check that a verified log read in full contains this previously observed head.
pub(super) fn check_prefix(read: &LogRead, pinned: Cursor) -> Result<()> {
    if pinned == Cursor::START {
        return Ok(());
    }
    let index = usize::try_from(pinned.seq.checked_sub(1).ok_or(Error::Format)?)
        .map_err(|_| Error::Format)?;
    let raw = read
        .raw
        .get(index)
        .ok_or(rs_pass_sync_proto::Error::Rollback)?;
    if rs_pass_sync_proto::frame_cursor(raw, pinned.seq)? != pinned {
        return Err(rs_pass_sync_proto::Error::Fork.into());
    }
    Ok(())
}

impl Vault {
    pub(crate) fn cursor(&self, key: &str) -> Result<Option<Cursor>> {
        saved_cursor(self.store.conn(), key)
    }

    pub(crate) fn own_cert(&self) -> Result<DeviceCert> {
        let row = self
            .store
            .devices()?
            .into_iter()
            .find(|r| r.id == self.author.device)
            .ok_or(Error::Format)?;
        Ok(DeviceCert::from_cbor(&row.cert)?)
    }

    // Keep local merges and offline edits outside the log while read-only. Control frames
    // can still advance the log without moving the record watermark.
    fn publish_after(&self) -> Result<Option<i64>> {
        if self.my_role()?.is_some_and(crate::Role::writes) {
            Ok(Some(self.store.meta(PUSHED)?.unwrap_or(0)))
        } else {
            Ok(None)
        }
    }

    /// Frames the next push writes: certificate (new log), unpushed revocations, membership
    /// entries and own records.
    pub(crate) fn pending_frames(&self) -> Result<usize> {
        let start = self.cursor(OWN_CURSOR)?.unwrap_or(Cursor::START);
        let records = match self.publish_after()? {
            Some(after) => self.store.count_authored_after(self.author.device, after)?,
            None => 0,
        };
        let revocations = self.revocations()?.values().filter(|(_, p)| !p).count();
        let entries = crate::store::count_unpushed_entries(self.store.conn())?;
        Ok(usize::from(start.seq == 0) + revocations + entries + records)
    }

    /// Only Resume can reconcile a potentially accepted succession with the old cursor.
    /// This also protects Direct, which persists outgoing frames during preparation.
    pub(crate) fn outgoing(&self) -> Result<Option<round::Outgoing>> {
        if self.pending_rekey()? {
            return Err(Error::KeyEpochConflict);
        }
        self.collect_outgoing()
    }

    /// Own frames not yet in the log: certificate (new log), revocations, membership entries,
    /// records. `None` if there is nothing to push.
    pub(crate) fn collect_outgoing(&self) -> Result<Option<round::Outgoing>> {
        let start = self.cursor(OWN_CURSOR)?.unwrap_or(Cursor::START);
        let records = match self.publish_after()? {
            Some(after) => self
                .store
                .authored_after(self.id(), self.author.device, after)?,
            None => Vec::new(),
        };
        let mut payloads = Vec::with_capacity(records.len() + 1);
        if start.seq == 0 {
            payloads.push(Payload::DeviceCert(self.own_cert()?));
        }
        let revocations: Vec<_> = self
            .revocations()?
            .into_values()
            .filter_map(|(r, pushed)| (!pushed).then_some(r))
            .collect();
        payloads.extend(revocations.iter().cloned().map(Payload::Revocation));
        let entries: Vec<_> = crate::store::membership_entries(self.store.conn())?
            .into_iter()
            .filter(|(_, pushed)| !pushed)
            .filter_map(|(cbor, _)| rs_pass_sync_proto::membership::Entry::from_cbor(&cbor).ok())
            .collect();
        payloads.extend(
            entries
                .iter()
                .cloned()
                .map(|e| Payload::Membership(Box::new(e))),
        );
        payloads.extend(records.iter().map(|(_, r)| Payload::Record(r.to_proto())));
        if payloads.is_empty() {
            return Ok(None);
        }
        let (mut frames, mut end) = (Vec::with_capacity(payloads.len()), start);
        for payload in payloads {
            let (bytes, next) = append_frame(
                &self.keys.device,
                &end,
                self.id(),
                self.author.device,
                payload,
            )?;
            frames.push(bytes);
            end = next;
        }
        Ok(Some(round::Outgoing {
            start,
            end,
            frames,
            records: records.len(),
            last_record: records.last().map(|(seq, _)| *seq),
            revoked: revocations.iter().map(|r| r.device_id).collect(),
            entries: entries
                .iter()
                .map(rs_pass_sync_proto::membership::Entry::hash)
                .collect::<Result<_, _>>()?,
            checkpoint: None,
        }))
    }

    /// Record that `out` is in the own log.
    pub(crate) fn pushed(&mut self, out: &round::Outgoing) -> Result<usize> {
        let retain = self.retain_log_frames()?;
        let tx = self.store.transaction()?;
        let current = saved_cursor(&tx, OWN_CURSOR)?.unwrap_or(Cursor::START);
        if current == out.end {
            return Ok(0);
        }
        if current != out.start {
            return Err(rs_pass_sync_proto::Error::Fork.into());
        }
        set_meta(&tx, OWN_CURSOR, &encode_cursor(&out.end))?;
        if let Some(seq) = out.last_record {
            set_meta(&tx, PUSHED, &seq)?;
        }
        if retain {
            crate::store::put_frames(&tx, self.author.device, out.start.seq + 1, &out.frames)?;
        }
        crate::store::mark_revocations_pushed(&tx, &out.revoked)?;
        crate::store::mark_entries_pushed(&tx, &out.entries)?;
        if let Some(checkpoint) = out.checkpoint {
            set_meta(
                &tx,
                super::checkpoint::PUBLISHED,
                &super::checkpoint::encode(checkpoint)?,
            )?;
        }
        tx.commit()?;
        Ok(out.records)
    }

    /// Own log ahead of the local cursor: a crash between writing the log and saving the
    /// cursor, or a restored (older) vault file. Re-import own records missing locally from
    /// the own log read in full, then adopt its position.
    pub(crate) fn recover_from(&mut self, read: &LogRead) -> Result<()> {
        if let Some(cert) = &read.cert
            && cert != &self.own_cert()?
        {
            return Err(rs_pass_sync_proto::Error::Fork.into());
        }
        let published: HashSet<_> = read
            .frames
            .iter()
            .filter_map(|frame| match &frame.payload {
                Payload::Record(signed) => Some(signed.signature.to_bytes()),
                _ => None,
            })
            .collect();
        self.batch(|v| {
            check_prefix(read, v.cursor(OWN_CURSOR)?.unwrap_or(Cursor::START))?;
            if v.retain_log_frames()? {
                crate::store::put_frames(v.store.conn(), v.author.device, 1, &read.raw)?;
            }
            let mut ignored = SyncReport::default();
            for signed in read.frames.iter().filter_map(Verified::record) {
                v.apply(signed, &mut ignored)?;
            }
            let pushed =
                crate::store::requeue_unpublished(v.store.conn(), v.author.device, &published, 0)?;
            set_meta(v.store.conn(), OWN_CURSOR, &encode_cursor(&read.cursor))?;
            set_meta(v.store.conn(), PUSHED, &pushed)
        })
    }

    pub(crate) fn recover_own_suffix(
        &mut self,
        checkpoint: &super::checkpoint::Bootstrap,
        join: &rs_pass_sync_proto::JoinInfo,
        read: &LogRead,
    ) -> Result<()> {
        let first = self.own_cert()?;
        if read.cert.as_ref().is_some_and(|cert| cert != &first) {
            return Err(rs_pass_sync_proto::Error::Fork.into());
        }
        let mut published = checkpoint.own_signatures(self.author.device);
        published.extend(read.frames.iter().filter_map(|frame| match &frame.payload {
            Payload::Record(signed) => Some(signed.signature.to_bytes()),
            _ => None,
        }));
        let devices = self.devices.clone();
        let result = self.batch(|vault| {
            let watermark = vault.store.meta(PUSHED)?.unwrap_or(0);
            vault.recover_checkpoint(checkpoint, join)?;
            if vault.retain_log_frames()? {
                let base = read.frames.first().map_or(read.cursor, |first| Cursor {
                    seq: first.seq.saturating_sub(1),
                    hash: first.prev,
                });
                let author = vault.author.device;
                if base.seq < 2 {
                    return Err(rs_pass_sync_proto::Error::Pruned(base).into());
                }
                if super::history::stored_cursor(vault.store.conn(), author, 1)?.is_none() {
                    let first = read
                        .first
                        .as_ref()
                        .ok_or(rs_pass_sync_proto::Error::Pruned(base))?;
                    crate::store::put_frames(
                        vault.store.conn(),
                        author,
                        1,
                        std::slice::from_ref(first),
                    )?;
                }
                super::checkpoint::set_log_base(vault.store.conn(), author, base)?;
                crate::store::put_frames(vault.store.conn(), author, base.seq + 1, &read.raw)?;
            }
            let mut report = SyncReport::default();
            for signed in read.frames.iter().filter_map(Verified::record) {
                vault.apply(signed, &mut report)?;
            }
            let pushed = crate::store::requeue_unpublished(
                vault.store.conn(),
                vault.author.device,
                &published,
                watermark,
            )?;
            set_meta(vault.store.conn(), OWN_CURSOR, &encode_cursor(&read.cursor))?;
            set_meta(vault.store.conn(), PUSHED, &pushed)
        });
        if result.is_err() {
            self.devices = devices;
        }
        result
    }

    /// Cursors of every known device (start for those not read yet is implied).
    pub(crate) fn known_cursors(&self) -> Result<BTreeMap<DeviceId, Cursor>> {
        let mut known = BTreeMap::new();
        for row in self.store.devices()? {
            if let Some(cursor) = self.cursor(&cursor_key(row.id))? {
                known.insert(row.id, cursor);
            }
        }
        Ok(known)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cursor_round_trips() {
        let c = Cursor {
            seq: 7,
            hash: [3; 32],
        };
        assert_eq!(decode_cursor(&encode_cursor(&c)), Some(c));
        assert_eq!(decode_cursor(&[1, 2]), None);
    }
}
