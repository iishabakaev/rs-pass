//! Original signed frames retained on devices that copy logs between transports.
use std::collections::BTreeMap;

use rs_pass_model::DeviceId;
use rs_pass_sync_proto::{Cursor, frame_cursor};
use rusqlite::{Connection, OptionalExtension, params};

use super::log::{check_prefix, encode_cursor};
use super::{JOIN, OWN_CURSOR, SyncMethod, SyncTarget};
use crate::store::{put_frames, set_meta};
use crate::{Error, Result, Vault};

pub(crate) const DIRECT_CONTACT: &str = "sync.direct_contact";
pub(crate) const RECOVERY: &str = "sync.recovery_sources";
pub(crate) const MIRROR: &str = "sync.mirror";
pub(super) fn bump_config(conn: &Connection) -> Result<()> {
    conn.execute(
        "INSERT INTO meta(key,value) VALUES('sync.config_generation',1)
        ON CONFLICT(key) DO UPDATE SET value=value+1",
        [],
    )?;
    Ok(())
}

pub(super) fn receipt(target: &SyncTarget, device: DeviceId) -> String {
    format!("sync.mirror.{}.{device}", target.kind())
}

fn db_seq(seq: u64) -> Result<i64> {
    i64::try_from(seq).map_err(|_| Error::Format)
}

pub(super) fn stored_cursor(
    conn: &Connection,
    device: DeviceId,
    seq: u64,
) -> Result<Option<Cursor>> {
    if seq == 0 {
        return Ok(Some(Cursor::START));
    }
    let hash = conn
        .prepare_cached("SELECT hash FROM log_frames WHERE device_id=?1 AND seq=?2")?
        .query_row(params![device.as_bytes(), db_seq(seq)?], |r| {
            r.get::<_, [u8; 32]>(0)
        })
        .optional()?;
    if let Some(hash) = hash {
        return Ok(Some(Cursor { seq, hash }));
    }
    Ok(super::checkpoint::log_base(conn, device)?.filter(|base| base.seq == seq))
}

impl Vault {
    pub(crate) fn sync_generation(&self) -> Result<i64> {
        Ok(self
            .store
            .meta::<i64>("sync.config_generation")?
            .unwrap_or(0))
    }
    pub(crate) fn mirroring(&self) -> Result<bool> {
        Ok(self.store.meta::<bool>(MIRROR)?.unwrap_or(false))
    }

    pub(crate) fn retain_log_frames(&self) -> Result<bool> {
        Ok(self.p2p_mode()? || self.mirroring()?)
    }

    pub(super) fn confirm_delivery(
        &mut self,
        target: &SyncTarget,
        device: DeviceId,
        head: Cursor,
    ) -> Result<()> {
        let key = receipt(target, device);
        self.batch(|v| {
            if v.sync_generation()? != target.generation {
                return Err(Error::NotAttached);
            }
            let previous = v.cursor(&key)?.unwrap_or(Cursor::START);
            if previous.seq == head.seq && previous != head {
                return Err(rs_pass_sync_proto::Error::Fork.into());
            }
            if previous.seq >= head.seq {
                if stored_cursor(v.store.conn(), device, head.seq)? != Some(head) {
                    return Err(rs_pass_sync_proto::Error::Fork.into());
                }
                return Ok(());
            }
            set_meta(v.store.conn(), &key, &encode_cursor(&head))
        })
    }

    pub(super) fn log_heads(&self) -> Result<BTreeMap<DeviceId, Cursor>> {
        let mut heads = self.known_cursors()?;
        heads.insert(
            self.author.device,
            self.cursor(OWN_CURSOR)?.unwrap_or(Cursor::START),
        );
        Ok(heads)
    }

    /// Existing folder/server vaults only kept log heads. Fetch the signed history while
    /// the original source is still configured. Partial copies are safe to retry.
    pub(crate) fn prepare_second_transport(&mut self) -> Result<()> {
        if self.mirroring()? || !self.syncs()? {
            return Ok(());
        }
        let target = self.sync_targets()?.into_iter().next();
        if let Some(target) = &target {
            let source = self.open_transport()?.ok_or(Error::NotAttached)?;
            let join = source.read_join()?.ok_or(Error::FolderMismatch)?;
            let publish = self.absorb_join(&join)?;
            let keep = publish.as_ref().unwrap_or(&join);
            set_meta(self.store.conn(), JOIN, &keep.to_cbor()?)?;
            for (device, head) in self.log_heads()? {
                if stored_cursor(self.store.conn(), device, head.seq)? != Some(head) {
                    match self.with_authority(|auth| source.read(device, auth, None))? {
                        Ok(read) => {
                            check_prefix(&read, head)?;
                            let end = usize::try_from(head.seq).map_err(|_| Error::Format)?;
                            let prefix = read.raw.get(..end).ok_or(Error::Format)?;
                            let tx = self.store.transaction()?;
                            put_frames(&tx, device, 1, prefix)?;
                            tx.commit()?;
                        }
                        Err(rs_pass_sync_client::Error::Proto(
                            rs_pass_sync_proto::Error::Pruned(_),
                        )) => {
                            self.cache_retained_prefix(source.as_ref(), keep, device, head)?;
                        }
                        Err(error) => return Err(error.into()),
                    }
                }
                set_meta(
                    self.store.conn(),
                    &receipt(target, device),
                    &encode_cursor(&head),
                )?;
            }
        }
        Ok(())
    }

    fn cache_retained_prefix(
        &mut self,
        source: &dyn rs_pass_sync_client::Transport,
        join: &rs_pass_sync_proto::JoinInfo,
        device: DeviceId,
        head: Cursor,
    ) -> Result<()> {
        let roster = self.roster()?;
        let snapshot =
            super::checkpoint::Bootstrap::load_retained(source, join, roster.as_ref(), self.id())
                .ok_or(rs_pass_sync_proto::Error::Rollback)?;
        let base = snapshot
            .cursors()
            .get(&device)
            .copied()
            .ok_or(rs_pass_sync_proto::Error::Rollback)?;
        let count = head
            .seq
            .checked_sub(base.seq)
            .ok_or(rs_pass_sync_proto::Error::Rollback)?;
        let read = self.with_authority(|auth| source.read_anchored(device, auth, &base))??;
        let prefix = read
            .raw
            .get(..usize::try_from(count).map_err(|_| Error::Format)?)
            .ok_or(rs_pass_sync_proto::Error::Rollback)?;
        let actual = prefix
            .last()
            .map_or(Ok(base), |raw| frame_cursor(raw, head.seq))?;
        if head != actual || read.incomplete_tail {
            return Err(rs_pass_sync_proto::Error::Fork.into());
        }
        let first = read.first.ok_or(Error::Format)?;
        let archive = snapshot.retained_bytes().ok_or(Error::Format)?;
        let tx = self.store.transaction()?;
        put_frames(&tx, device, 1, &[first])?;
        super::checkpoint::set_log_base(&tx, device, base)?;
        if let Some(first) = base.seq.checked_add(1) {
            put_frames(&tx, device, first, prefix)?;
        }
        set_meta(&tx, super::checkpoint::RETAINED, &archive)?;
        tx.commit()?;
        Ok(())
    }

    pub(crate) fn configure_transport(
        &mut self,
        method: SyncMethod,
        value: &dyn rusqlite::ToSql,
        additional: bool,
        generation: i64,
    ) -> Result<()> {
        self.batch(|v| {
            if v.sync_generation()? != generation {
                return Err(Error::AlreadyAttached);
            }
            let db = v.store.conn();
            if additional {
                let migrating = !v.mirroring()?;
                if migrating {
                    // A concurrent legacy round may have advanced since backfill. Retry the
                    // attachment before making a sparse cache visible to any reader.
                    for (device, head) in v.log_heads()? {
                        if stored_cursor(db, device, head.seq)? != Some(head) {
                            return Err(rs_pass_sync_proto::Error::Rollback.into());
                        }
                    }
                }
                let mut mask = v.store.meta::<u8>(RECOVERY)?.unwrap_or(0);
                if migrating {
                    mask |= u8::from(v.sync_folder()?.is_some())
                        + 2 * u8::from(v.sync_server()?.is_some());
                    if v.sync_recovering()? && v.p2p_mode()? {
                        mask |= SyncMethod::Direct.bit();
                    }
                }
                // A new Direct endpoint starts without any peer-published history; an
                // existing folder or server may already contain this device's later frames.
                if method != SyncMethod::Direct {
                    mask |= method.bit();
                }
                set_meta(db, MIRROR, &true)?;
                set_meta(db, RECOVERY, &mask)?;
                set_meta(db, super::RESTORED, &(mask != 0))?;
            }
            set_meta(db, method.key(), &value)?;
            bump_config(db)
        })
    }

    pub(crate) fn checked_recovery_source(&self, bit: u8) -> Result<()> {
        if let Some(mask) = self.store.meta::<u8>(RECOVERY)? {
            let pending = mask & !bit;
            if pending != 0 {
                return set_meta(self.store.conn(), RECOVERY, &pending);
            }
        }
        self.store.conn().execute(
            "DELETE FROM meta WHERE key IN (?1,?2)",
            [RECOVERY, super::RESTORED],
        )?;
        Ok(())
    }
}

/// A bounded chunk, always at least one complete frame when there is data. Verify the
/// sequence and stored bytes before forwarding; never hold a database lock over network I/O.
pub(super) fn frame_batch(
    conn: &Connection,
    device: DeviceId,
    start: Cursor,
    end: u64,
) -> Result<(Vec<Vec<u8>>, Cursor)> {
    const BUDGET: usize = 8 * 1024 * 1024;
    let mut stmt = conn.prepare_cached(
        "SELECT seq, frame, hash FROM log_frames WHERE device_id=?1 AND seq>?2 AND seq<=?3 ORDER BY seq",
    )?;
    let mut rows = stmt.query(params![device.as_bytes(), db_seq(start.seq)?, db_seq(end)?])?;
    let mut frames = Vec::new();
    let mut bytes = 0usize;
    let mut cursor = start;
    while let Some(row) = rows.next()? {
        let seq = u64::try_from(row.get::<_, i64>(0)?).map_err(|_| Error::Format)?;
        let frame: Vec<u8> = row.get(1)?;
        if !frames.is_empty() && bytes.saturating_add(frame.len()) > BUDGET {
            break;
        }
        let next = frame_cursor(&frame, seq)?;
        if cursor.seq.checked_add(1) != Some(seq) || next.hash != row.get::<_, [u8; 32]>(2)? {
            return Err(rs_pass_sync_proto::Error::Fork.into());
        }
        bytes += frame.len();
        frames.push(frame);
        cursor = next;
    }
    if cursor.seq < end && frames.is_empty() {
        return Err(rs_pass_sync_proto::Error::Fork.into());
    }
    Ok((frames, cursor))
}
