//! Direct hosts keep the signed certificate and a sparse suffix in one SQLite transaction.

use rs_pass_model::DeviceId;
use rs_pass_sync_proto::membership::Roster;
use rs_pass_sync_proto::{AckQuorum, Authority, CheckpointRef, Cursor, JoinInfo, continue_log};
use rusqlite::{Connection, OptionalExtension as _, params};

use super::Bootstrap;
use super::retention::retention_error;
use crate::store::set_meta;
use crate::{Error, Result, Vault};

impl Vault {
    pub(super) fn reclaim_direct(&mut self) -> Result<bool> {
        if self.sync_recovering()? {
            return Err(retention_error("finish recovering the local log first"));
        }
        let join_pin = self.store.meta::<Vec<u8>>(crate::sync::JOIN)?;
        let join = self.current_join()?;
        let reference = join
            .checkpoint
            .ok_or_else(|| retention_error("no checkpoint is available"))?;
        let roster = self.roster()?;
        self.verify_join(&join, roster.as_ref())?;
        let proof = self.with_authority(|auth| {
            self.local_checkpoint(auth, roster.as_ref(), &join, reference)
        })??;
        let enrolled = self.device_certificates()?;
        self.with_authority(|auth| {
            AckQuorum {
                vault: self.id(),
                checkpoint: reference,
                auth,
                roster: roster.as_ref(),
                revocations: &join.revocations,
                enrolled: &enrolled,
            }
            .verify(&join.checkpoint_acks)
        })?
        .map_err(|_| retention_error("waiting for signed receipts from every enrolled device"))?;
        let cut = proof
            .snapshot
            .heads
            .iter()
            .find(|head| head.cert.device_id == self.author.device)
            .ok_or_else(|| retention_error("this device has no covered prefix"))?
            .cursor;
        let id = self.author.device;
        if cut.seq < 2 || log_base(self.store.conn(), id)?.is_some_and(|base| base.seq >= cut.seq) {
            return Ok(false);
        }
        let covered = proof.cursors();
        let archive = proof.retention_proof(&join, &enrolled)?.to_cbor()?;
        let tx = self.store.transaction()?;
        check_reclamation_scope(&tx, join_pin.as_deref(), &enrolled, &covered)?;
        if crate::sync::history::stored_cursor(&tx, id, cut.seq)? != Some(cut) {
            return Err(rs_pass_sync_proto::Error::Fork.into());
        }
        set_meta(&tx, &base_key(id), &super::super::log::encode_cursor(&cut))?;
        set_meta(&tx, super::RETAINED, &archive)?;
        let cut = i64::try_from(cut.seq).map_err(|_| Error::Format)?;
        tx.execute(
            "DELETE FROM log_frames WHERE device_id=?1 AND seq BETWEEN 2 AND ?2",
            params![id.as_bytes(), cut],
        )?;
        tx.commit()?;
        Ok(true)
    }

    fn local_checkpoint(
        &self,
        auth: &dyn Authority,
        roster: Option<&Roster>,
        join: &JoinInfo,
        reference: CheckpointRef,
    ) -> Result<Bootstrap> {
        let mut query = self
            .store
            .conn()
            .prepare_cached("SELECT frame FROM log_frames WHERE device_id=?1 AND seq=?2")?;
        let mut frame = |seq: u64| -> Result<Vec<u8>> {
            let seq = i64::try_from(seq).map_err(|_| Error::Format)?;
            Ok(query.query_row(params![reference.writer.as_bytes(), seq], |r| r.get(0))?)
        };
        let read = continue_log(
            &frame(1)?,
            &frame(reference.frame.seq)?,
            auth,
            self.id(),
            reference.writer,
            &reference.before,
        )?;
        Bootstrap::from_read(read, auth, roster, join, self.id(), reference)
            .ok_or_else(|| retention_error("the local checkpoint could not be verified"))
    }
}

fn check_reclamation_scope(
    conn: &Connection,
    join_pin: Option<&[u8]>,
    enrolled: &std::collections::BTreeMap<DeviceId, rs_pass_sync_proto::DeviceCert>,
    covered: &std::collections::BTreeMap<DeviceId, Cursor>,
) -> Result<()> {
    let current: Option<Vec<u8>> = conn
        .query_row(
            "SELECT value FROM meta WHERE key=?1",
            [crate::sync::JOIN],
            |row| row.get(0),
        )
        .optional()?;
    if current.as_deref() != join_pin {
        return Err(retention_error("Direct checkpoint metadata changed"));
    }
    let mut query = conn.prepare("SELECT id FROM devices")?;
    let ids = query.query_map([], |row| row.get(0).map(DeviceId::from_bytes))?;
    for id in ids {
        let id = id?;
        if !enrolled.contains_key(&id) {
            return Err(retention_error("Direct device enrollment changed"));
        }
        if let Some(base) = log_base(conn, id)?
            && covered.get(&id).is_none_or(|cursor| {
                cursor.seq < base.seq || cursor.seq == base.seq && *cursor != base
            })
        {
            return Err(retention_error(
                "the checkpoint does not cover a retained Direct base",
            ));
        }
    }
    Ok(())
}

fn base_key(id: DeviceId) -> String {
    format!("sync.checkpoint.base.{id}")
}

pub(in crate::sync) fn set_log_base(conn: &Connection, id: DeviceId, cut: Cursor) -> Result<()> {
    set_meta(conn, &base_key(id), &super::super::log::encode_cursor(&cut))
}

pub(crate) fn log_base(conn: &Connection, id: DeviceId) -> Result<Option<Cursor>> {
    conn.query_row("SELECT value FROM meta WHERE key=?1", [base_key(id)], |r| {
        r.get::<_, Vec<u8>>(0)
    })
    .optional()?
    .map(|bytes| super::super::log::decode_cursor(&bytes).ok_or(Error::Format))
    .transpose()
}
