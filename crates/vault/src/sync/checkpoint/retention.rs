//! Issue receipts only after the local transaction has committed authenticated cursors.

use std::collections::BTreeMap;

use rs_pass_model::{DeviceId, VaultId};
use rs_pass_sync_client::Transport;
use rs_pass_sync_proto::membership::Roster;
use rs_pass_sync_proto::{
    AckQuorum, Authority, CheckpointAck, CheckpointRef, Cursor, DeviceCert, JoinInfo,
};

use crate::store::set_meta;
use crate::sync::JOIN;
use crate::{Error, Result, Vault};

use super::Bootstrap;

const LOCAL_ACK: &str = "sync.checkpoint.ack";

#[derive(Debug)]
pub(crate) struct AckCandidate {
    bootstrap: Bootstrap,
    witnessed: BTreeMap<DeviceId, Cursor>,
}

impl AckCandidate {
    pub(crate) fn load(
        transport: &dyn Transport,
        auth: &dyn Authority,
        roster: Option<&Roster>,
        join: &JoinInfo,
        vault: VaultId,
    ) -> Option<Self> {
        let bootstrap = Bootstrap::load(transport, auth, roster, join, vault)?;
        let mut witnessed = BTreeMap::new();
        for (device, covered) in bootstrap.cursors() {
            let read = transport.read_anchored(device, auth, &covered).ok()?;
            if read.incomplete_tail {
                return None;
            }
            witnessed.insert(device, read.cursor);
        }
        Some(Self {
            bootstrap,
            witnessed,
        })
    }
}

impl Vault {
    /// Reclaim this device's covered prefix after every enrolled device acknowledges it.
    ///
    /// # Errors
    /// Sync is incomplete, a receipt is missing, or atomic reclamation is unavailable.
    pub fn reclaim_sync(&mut self) -> Result<bool> {
        super::observe("reclaim", || self.reclaim_checkpoint())
    }

    fn reclaim_checkpoint(&mut self) -> Result<bool> {
        let targets = self.sync_targets()?;
        if targets.is_empty() {
            return if self.p2p_mode()? {
                self.reclaim_direct()
            } else {
                Err(Error::NotAttached)
            };
        }
        super::clean(&self.sync_now()?)?;
        // The previous round may have committed this device's receipt.
        super::clean(&self.sync_now()?)?;
        let mut reclaimed = false;
        for target in &targets {
            reclaimed |= self.reclaim_at(target, &targets)?;
        }
        Ok(reclaimed)
    }

    fn reclaim_at(
        &self,
        target: &crate::sync::SyncTarget,
        targets: &[crate::sync::SyncTarget],
    ) -> Result<bool> {
        let transport = target.open(self)?;
        let join = transport.read_join()?.ok_or(Error::FolderMismatch)?;
        let roster = self.roster()?;
        self.verify_join(&join, roster.as_ref())?;
        self.with_authority(|auth| {
            let proof =
                Bootstrap::load(transport.as_ref(), auth, roster.as_ref(), &join, self.id())
                    .ok_or_else(|| {
                        retention_error("the advertised checkpoint could not be verified")
                    })?;
            self.check_retained_bases(transport.as_ref(), auth, &proof, targets)?;
            let mut enrolled = self.device_certificates()?;
            for head in &proof.snapshot.heads {
                let id = head.cert.device_id;
                if enrolled
                    .insert(id, head.cert.clone())
                    .is_some_and(|cert| cert != head.cert)
                {
                    return Err(rs_pass_sync_proto::Error::Fork.into());
                }
            }
            if transport
                .devices()?
                .iter()
                .any(|id| !enrolled.contains_key(id))
            {
                return Err(retention_error("the destination has additional devices"));
            }
            AckQuorum {
                vault: self.id(),
                checkpoint: proof.reference,
                auth,
                roster: roster.as_ref(),
                revocations: &join.revocations,
                enrolled: &enrolled,
            }
            .verify(&join.checkpoint_acks)
            .map_err(|_| {
                retention_error("waiting for signed receipts from every enrolled device")
            })?;
            let cut = proof
                .snapshot
                .heads
                .iter()
                .find(|head| head.cert.device_id == self.author.device)
                .ok_or_else(|| retention_error("this device has no covered prefix"))?
                .cursor;
            let expected = self
                .cursor(crate::sync::OWN_CURSOR)?
                .unwrap_or(Cursor::START);
            let archive = proof.retention_proof(&join, &enrolled)?;
            Ok(transport.prune_own(
                self.author.device,
                auth,
                proof.reference,
                cut,
                expected,
                &archive,
            )?)
        })?
    }

    fn check_retained_bases(
        &self,
        transport: &dyn Transport,
        auth: &dyn Authority,
        proof: &Bootstrap,
        targets: &[crate::sync::SyncTarget],
    ) -> Result<()> {
        let mirrored = self.mirroring()?;
        let coverage = proof.cursors();
        for id in transport.devices()? {
            match transport.read(id, auth, None) {
                Ok(read) if !read.incomplete_tail => {}
                Err(rs_pass_sync_client::Error::Proto(rs_pass_sync_proto::Error::Pruned(base)))
                    if coverage
                        .get(&id)
                        .is_some_and(|cut| cut.seq > base.seq || *cut == base) => {}
                Err(rs_pass_sync_client::Error::Proto(rs_pass_sync_proto::Error::Pruned(_))) => {
                    return Err(retention_error(
                        "the checkpoint does not cover an existing retained base",
                    ));
                }
                Ok(_) => return Err(retention_error("the log has an incomplete tail")),
                Err(error) => return Err(error.into()),
            }
        }
        for head in &proof.snapshot.heads {
            let id = head.cert.device_id;
            let cut = head.cursor;
            if mirrored {
                let db = self.store.conn();
                if crate::sync::history::stored_cursor(db, id, cut.seq)? != Some(cut) {
                    return Err(retention_error(
                        "the mirror needs a verified cursor for the checkpoint",
                    ));
                }
                for destination in targets {
                    if self
                        .cursor(&crate::sync::history::receipt(destination, id))?
                        .is_none_or(|delivered| {
                            delivered.seq < cut.seq || delivered.seq == cut.seq && delivered != cut
                        })
                    {
                        return Err(retention_error(
                            "a sync destination has not received the covered prefix",
                        ));
                    }
                }
            }
        }
        Ok(())
    }

    pub(super) fn device_certificates(&self) -> Result<BTreeMap<DeviceId, DeviceCert>> {
        self.store
            .devices()?
            .into_iter()
            .map(|row| Ok((row.id, DeviceCert::from_cbor(&row.cert)?)))
            .collect()
    }

    pub(crate) fn own_ack(&self) -> Result<Option<CheckpointAck>> {
        self.store
            .meta::<Vec<u8>>(LOCAL_ACK)?
            .map(|bytes| minicbor::decode(&bytes).map_err(|_| Error::Format))
            .transpose()
    }

    pub(crate) fn needs_ack(&self, reference: Option<CheckpointRef>) -> Result<bool> {
        let Some(reference) = reference else {
            return Ok(false);
        };
        let Some(receipt) = self.own_ack()?.filter(|a| a.checkpoint() == reference) else {
            return Ok(true);
        };
        Ok(self
            .store
            .devices()?
            .iter()
            .any(|row| !receipt.enrolled().contains(&row.id)))
    }

    pub(crate) fn commit_ack(&self, candidate: &AckCandidate) -> Result<()> {
        let join = self.current_join()?;
        let snapshot = &candidate.bootstrap.snapshot;
        let reference = candidate.bootstrap.reference;
        if join.checkpoint != Some(reference)
            || join.epoch != snapshot.epoch
            || join.entries != snapshot.entries
            || join.revocations != snapshot.revocations
        {
            return Ok(());
        }
        let committed = self.log_heads()?;
        let coverage = candidate.bootstrap.cursors();
        for (device, cut) in coverage {
            let cursor = committed.get(&device).copied().unwrap_or(Cursor::START);
            if cursor != cut && candidate.witnessed.get(&device) != Some(&cursor) {
                return Ok(());
            }
        }
        self.save_receipt(reference)
    }

    pub(super) fn save_receipt(&self, reference: CheckpointRef) -> Result<()> {
        let devices = self.store.devices()?;
        let previous = self.own_ack()?.filter(|ack| ack.checkpoint() == reference);
        let receipt = CheckpointAck::issue(
            &self.keys.device,
            self.id(),
            reference,
            self.author.device,
            devices.iter().map(|device| device.id).chain(
                previous
                    .iter()
                    .flat_map(|ack| ack.enrolled().iter().copied()),
            ),
        )?;
        let bytes = minicbor::to_vec(receipt).map_err(|_| Error::Format)?;
        set_meta(self.store.conn(), LOCAL_ACK, &bytes)
    }

    pub(crate) fn merge_acks(&self, join: &mut JoinInfo) -> Result<()> {
        let Some(reference) = join.checkpoint else {
            join.checkpoint_acks.clear();
            return Ok(());
        };
        let prior = self
            .store
            .meta::<Vec<u8>>(JOIN)?
            .map(|bytes| JoinInfo::from_cbor(&bytes))
            .transpose()?
            .filter(|prior| prior.checkpoint == Some(reference));
        let certs = self.device_certificates()?;
        let own = self.own_ack()?;
        let mut valid: BTreeMap<DeviceId, Vec<CheckpointAck>> = BTreeMap::new();
        let incoming = std::mem::take(&mut join.checkpoint_acks);
        self.with_authority(|auth| {
            for ack in incoming
                .into_iter()
                .chain(prior.into_iter().flat_map(|old| old.checkpoint_acks))
                .chain(own)
            {
                let id = ack.device();
                if certs
                    .get(&id)
                    .is_some_and(|cert| ack.verify(self.id(), reference, cert, auth).is_ok())
                {
                    let candidates = valid.entry(id).or_default();
                    if !candidates
                        .iter()
                        .any(|candidate| covers_enrollment(candidate, &ack))
                    {
                        candidates.retain(|candidate| !covers_enrollment(&ack, candidate));
                        candidates.push(ack);
                    }
                }
            }
        })?;
        join.checkpoint_acks = valid
            .into_values()
            .flat_map(|mut candidates| {
                candidates.sort_by(|a, b| a.enrolled().cmp(b.enrolled()));
                candidates
            })
            .collect();
        Ok(())
    }
}

fn covers_enrollment(superset: &CheckpointAck, subset: &CheckpointAck) -> bool {
    subset
        .enrolled()
        .iter()
        .all(|id| superset.enrolled().binary_search(id).is_ok())
}

pub(super) fn retention_error(reason: &'static str) -> Error {
    rs_pass_sync_proto::Error::Format {
        what: "checkpoint retention",
        reason: reason.into(),
    }
    .into()
}
