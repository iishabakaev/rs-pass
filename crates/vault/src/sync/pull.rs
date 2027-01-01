//! Merging other devices' pulled logs: per-frame checks against revocations, member bounds
//! and leaves (`docs/tech/sync.md` § Membership, `docs/tech/sharing.md` § Membership).

use rs_pass_model::DeviceId;
use rs_pass_sync_proto::membership::{Op, Roster, UserId};
use rs_pass_sync_proto::{DeviceCert, Frame, LogRead, Payload, Verified, frame_cursor};

use super::log::encode_cursor;
use super::{SyncReport, cursor_key};
use crate::store::{DeviceRow, set_meta};
use crate::{Error, Result, Vault};

/// One pulled log while its frames are applied.
struct PulledLog<'a> {
    device: DeviceId,
    cert: &'a DeviceCert,
    roster: Option<&'a Roster>,
    /// Shared vault: no frame beyond the member bound of `cert`.
    bound: Option<u64>,
    /// User `device` belongs to in a shared vault.
    member: Option<UserId>,
    leave_key: String,
    /// Frame carrying the member's own leave; nothing after it is trusted.
    left_at: Option<u64>,
    /// Revocation bound of `device`; changes only with a revocation or membership frame.
    accepted: Option<u64>,
}

impl Vault {
    /// Merge other devices' logs read from the transport.
    pub(crate) fn merge_pulled(
        &mut self,
        pulled: Vec<rs_pass_sync_client::Pulled>,
        report: &mut SyncReport,
    ) -> Result<()> {
        let roster = self.roster()?;
        for pulled in pulled {
            let mut delta = SyncReport::default();
            let applied = pulled.read.map_err(Error::from).and_then(|read| {
                let new_device = read
                    .cert
                    .as_ref()
                    .map(|cert| cert.device_id)
                    .filter(|id| !self.devices.contains_key(id));
                let result =
                    self.batch(|v| v.apply_log(pulled.device, read, roster.as_ref(), &mut delta));
                if result.is_err()
                    && let Some(id) = new_device
                {
                    self.devices.remove(&id);
                }
                result
            });
            match applied {
                Err(Error::Revoked) => return Err(Error::Revoked),
                Err(e) => report.errors.push((pulled.device, e)),
                Ok(()) => {
                    report.pulled += delta.pulled;
                    report.merged += delta.merged;
                    report.refused_frames += delta.refused_frames;
                    report.conflicts.extend(delta.conflicts);
                }
            }
        }
        Ok(())
    }

    fn apply_log(
        &mut self,
        device: DeviceId,
        read: LogRead,
        roster: Option<&Roster>,
        report: &mut SyncReport,
    ) -> Result<()> {
        let Some(cert) = read.cert else {
            return Ok(());
        };
        if self
            .devices
            .get(&device)
            .is_some_and(|key| *key != cert.device_key)
        {
            return Err(rs_pass_sync_proto::Error::Fork.into());
        }
        let local = self
            .cursor(&cursor_key(device))?
            .unwrap_or(rs_pass_sync_proto::Cursor::START);
        if read.frames.first().is_some_and(|frame| frame.seq == 1) && read.cursor.seq < local.seq {
            return Err(rs_pass_sync_proto::Error::Rollback.into());
        }
        if let Some(first) = read.frames.first()
            && let Some(offset) = local.seq.checked_sub(first.seq)
            && let Ok(offset) = usize::try_from(offset)
            && let Some(raw) = read.raw.get(offset)
            && frame_cursor(raw, local.seq)? != local
        {
            return Err(rs_pass_sync_proto::Error::Fork.into());
        }
        if self.retain_log_frames()?
            && read.base.is_some()
            && local.seq > 1
            && super::history::stored_cursor(self.store.conn(), device, 1)?.is_none()
            && let Some(original) = &read.first
        {
            crate::store::put_frames(self.store.conn(), device, 1, std::slice::from_ref(original))?;
            super::checkpoint::set_log_base(self.store.conn(), device, local)?;
        }
        if self.retain_log_frames()?
            && let Some(first) = read.frames.first()
            && (first.seq == 1
                || !self
                    .store
                    .meta::<bool>(super::checkpoint::BOOTSTRAPPED)?
                    .unwrap_or(false)
                || super::history::stored_cursor(self.store.conn(), device, 1)?.is_some())
        {
            crate::store::put_frames(self.store.conn(), device, first.seq, &read.raw)?;
        }
        // Shared vault: records only from writers, and none beyond a member bound.
        let bound = roster.and_then(|r| r.frame_bound(&cert));
        let row = DeviceRow {
            id: cert.device_id,
            verifying_key: cert.device_key.to_bytes(),
            cert: cert.to_cbor()?,
        };
        crate::store::add_device_if_new(self.store.conn(), &row)?;
        self.devices.insert(cert.device_id, cert.device_key);
        // A member who left bounds itself; trust no bound past the frame carrying the leave.
        let leave_key = format!("sync.leave.{device}");
        let left_at: Option<u64> = self
            .store
            .meta::<i64>(&leave_key)?
            .and_then(|v| u64::try_from(v).ok());
        let member = roster.map(|r| cert.user_id.unwrap_or(r.genesis_user));
        let mut log = PulledLog {
            device,
            cert: &cert,
            roster,
            bound,
            member,
            leave_key,
            left_at,
            accepted: self.accepted_until(device)?,
        };
        if read.cursor.seq <= local.seq {
            if read.cursor.seq == local.seq && read.cursor != local {
                return Err(rs_pass_sync_proto::Error::Fork.into());
            }
            return Ok(());
        }
        if read
            .frames
            .first()
            .is_none_or(|f| f.seq > local.seq.saturating_add(1))
        {
            return Err(rs_pass_sync_proto::Error::Rollback.into());
        }
        for frame in read.frames.into_iter().filter(|f| f.seq > local.seq) {
            self.apply_frame(&mut log, frame, report)?;
        }
        set_meta(
            self.store.conn(),
            &cursor_key(device),
            &encode_cursor(&read.cursor),
        )
    }

    /// Refuse `frame` beyond a revocation, member bound or leave; else take in its record,
    /// revocation or membership entry.
    fn apply_frame(
        &mut self,
        log: &mut PulledLog<'_>,
        frame: Verified<Frame>,
        report: &mut SyncReport,
    ) -> Result<()> {
        let seq = frame.seq;
        let beyond = |until: u64| seq > until;
        if log.accepted.is_some_and(beyond)
            || log.bound.is_some_and(beyond)
            || log.left_at.is_some_and(beyond)
        {
            report.refused_frames += 1;
            return Ok(());
        }
        if matches!(frame.payload, Payload::Record(_)) {
            if !log.roster.is_none_or(|r| r.may_write_at(log.cert, seq)) {
                report.refused_frames += 1;
            } else if let Some(signed) = frame.into_record()
                && self.apply(signed, report)?
            {
                report.pulled += 1;
            }
            return Ok(());
        }
        match frame.into_inner().payload {
            Payload::Revocation(r) => {
                self.adopt_revocation(&r, true)?;
                log.accepted = self.accepted_until(log.device)?;
            }
            Payload::Membership(entry) => {
                let leaves = matches!(&entry.op,
                    Op::Remove { user_id, .. }
                        if *user_id == entry.signer && Some(entry.signer) == log.member);
                if leaves && log.left_at.is_none_or(|at| seq < at) {
                    log.left_at = Some(seq);
                    let at = i64::try_from(seq).map_err(|_| Error::Format)?;
                    set_meta(self.store.conn(), &log.leave_key, &at)?;
                }
                self.absorb_entries([entry.as_ref()])?;
                // The roster verifies revocations.
                log.accepted = self.accepted_until(log.device)?;
            }
            Payload::Record(_) | Payload::DeviceCert(_) | Payload::Checkpoint(_) => {}
        }
        Ok(())
    }

    /// Last accepted frame of a revoked `device`.
    fn accepted_until(&self, device: DeviceId) -> Result<Option<u64>> {
        Ok(self
            .revocations()?
            .get(&device)
            .map(|(r, _)| r.accepted_until))
    }
}

#[cfg(test)]
mod tests;
