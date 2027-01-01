//! Publish an owner checkpoint and install one before the first log pull.

use std::collections::{BTreeMap, HashSet};

use rs_pass_model::{DeviceId, VaultId};
use rs_pass_sync_client::{Pulled, Transport};
use rs_pass_sync_proto::membership::{Role, Roster};
use rs_pass_sync_proto::{
    Authority, Checkpoint, CheckpointHead, CheckpointRef, Cursor, DeviceCert, JoinInfo, LogRead,
    Payload, RetainedProof, Verified, append_frame, frame_cursor,
};

use super::log::encode_cursor;
use super::round::Outgoing;
use super::{JOIN, OWN_CURSOR, SyncReport, cursor_key};
use crate::session::now;
use crate::store::{DeviceRow, add_device_if_new, set_meta};
use crate::{Error, Result, Vault};

mod retention;
pub(crate) use retention::AckCandidate;
mod direct_retention;
pub(crate) use direct_retention::log_base;
pub(super) use direct_retention::set_log_base;

pub(super) const PUBLISHED: &str = "sync.checkpoint.published";
pub(crate) const BOOTSTRAPPED: &str = "sync.checkpoint.bootstrapped";
pub(crate) const RETAINED: &str = "sync.checkpoint.retained";

#[derive(Debug)]
pub(crate) struct Bootstrap {
    reference: CheckpointRef,
    snapshot: Verified<Checkpoint>,
    first: Vec<u8>,
    raw: Vec<u8>,
    archived_join: Option<JoinInfo>,
    archive: Option<Vec<u8>>,
}

impl Bootstrap {
    pub(super) fn own_signatures(&self, author: DeviceId) -> HashSet<[u8; 64]> {
        self.snapshot
            .records
            .iter()
            .filter(|r| r.record.device == author)
            .map(|r| r.signature.to_bytes())
            .collect()
    }
    pub(crate) fn load(
        transport: &dyn Transport,
        auth: &dyn Authority,
        roster: Option<&Roster>,
        join: &JoinInfo,
        vault: VaultId,
    ) -> Option<Self> {
        let reference = join.checkpoint?;
        if reference.before.seq == 0
            || reference.before.seq.checked_add(1) != Some(reference.frame.seq)
        {
            return None;
        }
        let read = transport
            .read_anchored(reference.writer, auth, &reference.before)
            .ok()?;
        Self::from_read(read, auth, roster, join, vault, reference)
    }

    fn from_read(
        read: LogRead,
        auth: &dyn Authority,
        roster: Option<&Roster>,
        join: &JoinInfo,
        vault: VaultId,
        reference: CheckpointRef,
    ) -> Option<Self> {
        let frame = read.frames.into_iter().next()?;
        let raw = read.raw.into_iter().next()?;
        if frame.vault_id != vault
            || frame.device_id != reference.writer
            || frame.seq != reference.frame.seq
            || frame_cursor(&raw, frame.seq).ok()? != reference.frame
        {
            return None;
        }
        let snapshot = frame
            .into_checkpoint(auth, roster, join, &read.cert?)
            .ok()?;
        (snapshot.created == reference.created).then_some(Self {
            reference,
            snapshot,
            first: read.first?,
            raw,
            archived_join: None,
            archive: None,
        })
    }

    pub(crate) fn load_retained(
        transport: &dyn Transport,
        current: &JoinInfo,
        roster: Option<&Roster>,
        vault: VaultId,
    ) -> Option<Self> {
        let proof = transport.retained_checkpoint().ok()??;
        let (reference, snapshot, archived_join) = proof.verify(vault, current, roster).ok()?;
        let archive = proof.to_cbor().ok()?;
        Some(Self {
            reference,
            snapshot,
            first: proof.first,
            raw: proof.frame,
            archived_join: Some(archived_join),
            archive: Some(archive),
        })
    }

    pub(crate) fn receipt_policy<'a>(&'a self, current: &'a JoinInfo) -> &'a JoinInfo {
        self.archived_join.as_ref().unwrap_or(current)
    }

    pub(super) fn retained_bytes(&self) -> Option<&[u8]> {
        self.archive.as_deref()
    }

    fn retention_proof(
        &self,
        join: &JoinInfo,
        certificates: &BTreeMap<DeviceId, DeviceCert>,
    ) -> Result<RetainedProof> {
        Ok(RetainedProof {
            join: join.to_cbor()?,
            first: self.first.clone(),
            frame: self.raw.clone(),
            certificates: certificates
                .values()
                .map(|cert| cert.to_cbor().map(Into::into))
                .collect::<rs_pass_sync_proto::Result<_>>()?,
        })
    }

    pub(crate) fn cursors(&self) -> BTreeMap<DeviceId, Cursor> {
        self.snapshot
            .heads
            .iter()
            .map(|head| {
                let id = head.cert.device_id;
                let cursor = if id == self.reference.writer {
                    self.reference.frame
                } else {
                    head.cursor
                };
                (id, cursor)
            })
            .collect()
    }
}

pub(super) fn encode(reference: CheckpointRef) -> Result<Vec<u8>> {
    minicbor::to_vec(reference).map_err(|_| Error::Format)
}

fn incomplete() -> Error {
    rs_pass_sync_proto::Error::Format {
        what: "checkpoint",
        reason: "finish syncing every attached destination before publishing".into(),
    }
    .into()
}

fn clean(report: &SyncReport) -> Result<()> {
    if report.errors.is_empty() && report.transport_errors.is_empty() {
        Ok(())
    } else {
        Err(incomplete())
    }
}

fn observe<T>(operation: &'static str, action: impl FnOnce() -> Result<T>) -> Result<T> {
    tracing::debug!(operation, "checkpoint operation started");
    let result = action();
    match &result {
        Ok(_) => tracing::debug!(operation, "checkpoint operation completed"),
        Err(error) => tracing::warn!(
            operation,
            cause = crate::members::operation_log::cause(error),
            "checkpoint operation failed"
        ),
    }
    result
}

impl Vault {
    /// Publish the latest signed records and their covered heads as one owner checkpoint.
    ///
    /// # Errors
    /// Non-owners, incomplete sync, oversized snapshots, or transport and storage errors.
    pub fn compact_sync(&mut self) -> Result<()> {
        observe("compact", || self.compact_checkpoint())
    }

    fn compact_checkpoint(&mut self) -> Result<()> {
        if self.my_role()? != Some(Role::Owner) {
            return Err(Error::NotOwner);
        }
        clean(&self.sync_now()?)?;
        let transport = if self.retain_log_frames()? {
            None
        } else {
            self.open_transport()?
        };
        if let Some(t) = &transport {
            let start = self.cursor(OWN_CURSOR)?.unwrap_or(Cursor::START);
            match self.with_authority(|auth| t.read(self.author.device, auth, None))? {
                Ok(read) => {
                    super::log::check_prefix(&read, start)?;
                    if read.cursor != start {
                        self.recover_from(&read)?;
                    }
                }
                Err(rs_pass_sync_client::Error::Proto(rs_pass_sync_proto::Error::Pruned(_))) => {
                    let read = self.with_authority(|auth| {
                        t.read_anchored(self.author.device, auth, &start)
                    })??;
                    if read.cursor != start || read.incomplete_tail {
                        return Err(incomplete());
                    }
                }
                Err(error) => return Err(error.into()),
            }
        }
        if self.pending_frames()? != 0 {
            clean(&self.sync_now()?)?;
        }
        if self.sync_recovering()?
            || self.pending_frames()? != 0
            || self.my_role()? != Some(Role::Owner)
        {
            return Err(incomplete());
        }
        let out = self.checkpoint_outgoing()?;
        if let Some(t) = transport {
            self.with_authority(|auth| t.push(self.author.device, auth, &out.start, &out.frames))??;
        }
        self.pushed(&out)?;
        if let Some(reference) = out.checkpoint {
            self.save_receipt(reference)?;
        }
        clean(&self.sync_now()?)
    }

    fn checkpoint_outgoing(&self) -> Result<Outgoing> {
        let start = self.cursor(OWN_CURSOR)?.ok_or(Error::Format)?;
        let cursors = self.log_heads()?;
        let mut heads = Vec::new();
        for row in self.store.devices()? {
            if let Some(&cursor) = cursors.get(&row.id).filter(|c| c.seq != 0) {
                let cert = DeviceCert::from_cbor(&row.cert)?;
                let left_at = self
                    .store
                    .meta::<i64>(&format!("sync.leave.{}", row.id))?
                    .map(u64::try_from)
                    .transpose()
                    .map_err(|_| Error::Format)?;
                heads.push(CheckpointHead {
                    cert,
                    cursor,
                    left_at,
                });
            }
        }
        let join = self.current_join()?;
        let checkpoint = Checkpoint {
            created: now(),
            epoch: join.epoch,
            heads,
            records: self
                .store
                .latest(self.id())?
                .iter()
                .map(crate::record::SignedRecord::to_proto)
                .collect(),
            revocations: join.revocations.clone(),
            entries: join.entries.clone(),
        };
        let cert = self.own_cert()?;
        let roster = self.roster()?;
        let auth = roster
            .as_ref()
            .map_or(self.user.signing() as &dyn Authority, |r| r);
        checkpoint.verify(auth, roster.as_ref(), &join, &cert, self.id(), start)?;
        let created = checkpoint.created;
        let (bytes, end) = append_frame(
            &self.keys.device,
            &start,
            self.id(),
            self.author.device,
            Payload::Checkpoint(Box::new(checkpoint)),
        )?;
        Ok(Outgoing {
            start,
            end,
            frames: vec![bytes],
            records: 0,
            last_record: None,
            revoked: Vec::new(),
            entries: Vec::new(),
            checkpoint: Some(CheckpointRef {
                writer: self.author.device,
                before: start,
                frame: end,
                created,
            }),
        })
    }

    pub(super) fn checkpoint_reference(
        &self,
        remote: Option<CheckpointRef>,
    ) -> Result<Option<CheckpointRef>> {
        let local: Option<CheckpointRef> = self
            .store
            .meta::<Vec<u8>>(PUBLISHED)?
            .map(|bytes| minicbor::decode(&bytes).map_err(|_| Error::Format))
            .transpose()?;
        Ok(remote
            .into_iter()
            .chain(local)
            .max_by_key(|reference| reference.order()))
    }

    pub(super) fn bootstrap_from_join(&mut self, join: &JoinInfo) -> Result<()> {
        if join.checkpoint.is_none() {
            return Ok(());
        }
        let roster = self.roster()?;
        self.verify_join(join, roster.as_ref())?;
        let Some(transport) = self.open_transport()? else {
            return Ok(());
        };
        let auth = roster
            .as_ref()
            .map_or(self.user.signing() as &dyn Authority, |r| r);
        if let Some(bootstrap) =
            Bootstrap::load(transport.as_ref(), auth, roster.as_ref(), join, self.id()).or_else(
                || Bootstrap::load_retained(transport.as_ref(), join, roster.as_ref(), self.id()),
            )
        {
            self.install_checkpoint(&bootstrap, join)?;
        }
        Ok(())
    }

    pub(crate) fn install_checkpoint(
        &mut self,
        bootstrap: &Bootstrap,
        join: &JoinInfo,
    ) -> Result<()> {
        self.apply_checkpoint(bootstrap, join, false)?;
        if join.checkpoint == Some(bootstrap.reference) {
            self.save_receipt(bootstrap.reference)?;
        }
        Ok(())
    }

    pub(crate) fn recover_checkpoint(
        &mut self,
        bootstrap: &Bootstrap,
        join: &JoinInfo,
    ) -> Result<()> {
        self.apply_checkpoint(bootstrap, join, true)
    }

    fn apply_checkpoint(
        &mut self,
        bootstrap: &Bootstrap,
        join: &JoinInfo,
        recovering: bool,
    ) -> Result<()> {
        let devices = self.devices.clone();
        let result = self.batch(|v| v.seed_checkpoint(bootstrap, join, recovering));
        if result.is_err() {
            self.devices = devices;
        }
        result
    }

    fn seed_checkpoint(
        &mut self,
        bootstrap: &Bootstrap,
        join: &JoinInfo,
        recovering: bool,
    ) -> Result<()> {
        let known = self.known_cursors()?;
        if !recovering && !known.is_empty() {
            return Err(rs_pass_sync_proto::Error::Rollback.into());
        }
        for r in &join.revocations {
            self.adopt_revocation(r, true)?;
        }
        let revocations = self.revocations()?;
        let roster = self.roster()?;
        for head in &bootstrap.snapshot.heads {
            let id = head.cert.device_id;
            let key = head.cert.device_key;
            let covered = if id == bootstrap.reference.writer {
                bootstrap.reference.frame.seq
            } else {
                head.cursor.seq
            };
            if revocations
                .get(&id)
                .is_some_and(|(r, _)| covered > r.accepted_until)
                || roster
                    .as_ref()
                    .and_then(|r| r.frame_bound(&head.cert))
                    .is_some_and(|bound| covered > bound)
            {
                return Err(rs_pass_sync_proto::Error::Signature.into());
            }
            if (!recovering && id == self.author.device)
                || self.devices.get(&id).is_some_and(|known| *known != key)
            {
                return Err(rs_pass_sync_proto::Error::Fork.into());
            }
            let row = DeviceRow {
                id,
                verifying_key: key.to_bytes(),
                cert: head.cert.to_cbor()?,
            };
            add_device_if_new(self.store.conn(), &row)?;
            self.devices.insert(id, key);
            if let Some(seq) = head.left_at {
                let seq = i64::try_from(seq).map_err(|_| Error::Format)?;
                let key = format!("sync.leave.{id}");
                let min = self
                    .store
                    .meta::<i64>(&key)?
                    .map_or(seq, |old| old.min(seq));
                set_meta(self.store.conn(), &key, &min)?;
            }
        }
        let mut report = SyncReport::default();
        for record in bootstrap.snapshot.records() {
            self.apply(record, &mut report)?;
        }
        for (id, cursor) in bootstrap.cursors() {
            if id == self.author.device {
                continue;
            }
            if let Some(old) = known.get(&id) {
                if old.seq == cursor.seq && *old != cursor {
                    return Err(rs_pass_sync_proto::Error::Fork.into());
                }
                if old.seq >= cursor.seq {
                    continue;
                }
            }
            if recovering
                && self.retain_log_frames()?
                && super::history::stored_cursor(self.store.conn(), id, 1)?.is_some()
                && cursor.seq >= 2
                && super::history::stored_cursor(self.store.conn(), id, cursor.seq)?.is_none()
            {
                set_log_base(self.store.conn(), id, cursor)?;
            }
            set_meta(self.store.conn(), &cursor_key(id), &encode_cursor(&cursor))?;
        }
        set_meta(self.store.conn(), JOIN, &join.to_cbor()?)?;
        if let Some(archive) = &bootstrap.archive {
            set_meta(self.store.conn(), RETAINED, archive)?;
        }
        set_meta(self.store.conn(), BOOTSTRAPPED, &true)
    }
}

pub(crate) fn pull_anchored(
    transport: &dyn Transport,
    own: DeviceId,
    auth: &dyn Authority,
    known: &BTreeMap<DeviceId, Cursor>,
) -> Result<Vec<Pulled>> {
    Ok(transport
        .devices()?
        .into_iter()
        .filter(|device| *device != own)
        .map(|device| Pulled {
            device,
            read: match known.get(&device) {
                Some(cursor) => transport.read_anchored(device, auth, cursor),
                None => transport.read(device, auth, None),
            },
        })
        .collect())
}
