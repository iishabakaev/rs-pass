//! Historical policy and original signed bytes needed after a prefix is removed.

use std::collections::{BTreeMap, BTreeSet};

use minicbor::{Decode, Encode};
use rs_pass_crypto::VerifyingKey;
use rs_pass_model::{DeviceId, VaultId};

use crate::membership::{Entry, Membership, Role, Roster};
use crate::{
    AckQuorum, Authority, Checkpoint, CheckpointRef, Cursor, DeviceCert, Error, JoinInfo, Payload,
    Result, Verified, continue_log, decode_frames, format_error, frame_cursor,
};

/// Proof kept with a reclaimed log generation.
#[derive(Debug, Clone, Encode, Decode)]
#[cbor(map)]
pub struct RetainedProof {
    #[n(0)]
    #[cbor(with = "minicbor::bytes")]
    pub join: Vec<u8>,
    #[n(1)]
    #[cbor(with = "minicbor::bytes")]
    pub first: Vec<u8>,
    #[n(2)]
    #[cbor(with = "minicbor::bytes")]
    pub frame: Vec<u8>,
    #[n(3)]
    pub certificates: Vec<minicbor::bytes::ByteVec>,
}

impl RetainedProof {
    /// Before replacing an extent's existing proof, ensure that the new scope covers each
    /// prior cut. Both envelopes must already have passed policy and quorum validation.
    ///
    /// # Errors
    /// Invalid proof structure or an older or divergent cutoff.
    pub fn preserves(&self, previous: &Self) -> Result<()> {
        let next = self.coverage()?;
        let old = previous.coverage()?;
        if old.iter().any(|(id, before)| {
            next.get(id).is_none_or(|after| {
                after.seq < before.seq || after.seq == before.seq && after != before
            })
        }) {
            return Err(Error::Rollback);
        }
        Ok(())
    }

    fn coverage(&self) -> Result<BTreeMap<DeviceId, Cursor>> {
        let reference = JoinInfo::from_cbor(&self.join)?
            .checkpoint
            .ok_or(Error::Signature)?;
        let mut frames = decode_frames(&self.frame)?.into_iter();
        let frame = frames.next().ok_or(Error::Signature)?;
        let Payload::Checkpoint(snapshot) = frame.payload else {
            return Err(Error::Signature);
        };
        if frames.next().is_some() {
            return Err(Error::Signature);
        }
        Ok(snapshot
            .heads
            .into_iter()
            .map(|head| {
                let id = head.cert.device_id;
                let cursor = if id == reference.writer {
                    reference.frame
                } else {
                    head.cursor
                };
                (id, cursor)
            })
            .collect())
    }

    /// Verify the archived checkpoint under its own policy and check its covered heads
    /// against the current independently verified policy.
    ///
    /// # Errors
    /// Invalid historical policy, authority, receipt, cutoff, certificate or signature.
    pub fn verify(
        &self,
        vault: VaultId,
        current: &JoinInfo,
        roster: Option<&Roster>,
    ) -> Result<(CheckpointRef, Verified<Checkpoint>, JoinInfo)> {
        let old = JoinInfo::from_cbor(&self.join)?;
        let reference = old.checkpoint.ok_or(Error::Signature)?;
        let anchor = roster
            .and_then(|r| r.anchor)
            .unwrap_or(*current.user_public.signing());
        if old.user_id != current.user_id || old.epoch > current.epoch {
            return Err(Error::Signature);
        }
        let history = historical_roster(vault, &anchor, &old, current)?;
        let auth = history.as_ref().map_or(&anchor as &dyn Authority, |r| r);
        verify_old_join(&old, history.as_ref(), &anchor)?;
        let read = continue_log(
            &self.first,
            &self.frame,
            auth,
            vault,
            reference.writer,
            &reference.before,
        )?;
        if read.frames.len() != 1
            || read.cursor != reference.frame
            || frame_cursor(&self.frame, reference.frame.seq)? != reference.frame
        {
            return Err(Error::Signature);
        }
        let writer = read.cert.ok_or(Error::Signature)?;
        let frame = read.frames.into_iter().next().ok_or(Error::Signature)?;
        let snapshot = frame.into_checkpoint(auth, history.as_ref(), &old, &writer)?;
        if snapshot.created != reference.created {
            return Err(Error::Signature);
        }
        let enrolled = self.enrolled(&snapshot, auth)?;
        AckQuorum {
            vault,
            checkpoint: reference,
            auth,
            roster: history.as_ref(),
            revocations: &old.revocations,
            enrolled: &enrolled,
        }
        .verify(&old.checkpoint_acks)?;
        check_current_bounds(&snapshot, reference, current, roster)?;
        Ok((reference, snapshot, old))
    }

    fn enrolled(
        &self,
        snapshot: &Checkpoint,
        auth: &dyn Authority,
    ) -> Result<BTreeMap<DeviceId, DeviceCert>> {
        let mut enrolled: BTreeMap<_, _> = snapshot
            .heads
            .iter()
            .map(|h| (h.cert.device_id, h.cert.clone()))
            .collect();
        for bytes in &self.certificates {
            let cert = DeviceCert::from_cbor(bytes)?;
            auth.certify(&cert)?;
            if enrolled
                .insert(cert.device_id, cert.clone())
                .is_some_and(|prior| prior != cert)
            {
                return Err(Error::Signature);
            }
        }
        Ok(enrolled)
    }

    /// Decode an archival envelope, then verify it against the receiving vault.
    ///
    /// # Errors
    /// Malformed envelope.
    pub fn from_cbor(bytes: &[u8]) -> Result<Self> {
        minicbor::decode(bytes).map_err(|error| crate::decode_error("retained checkpoint", &error))
    }

    /// Encode this archival envelope.
    ///
    /// # Errors
    /// Encoding failed.
    pub fn to_cbor(&self) -> Result<Vec<u8>> {
        minicbor::to_vec(self).map_err(|_| format_error("retained checkpoint", "cannot encode"))
    }
}

fn historical_roster(
    vault: VaultId,
    anchor: &VerifyingKey,
    old: &JoinInfo,
    current: &JoinInfo,
) -> Result<Option<Roster>> {
    if old.entries.is_empty() {
        return Ok(None);
    }
    let allowed = current
        .entries
        .iter()
        .map(Entry::hash)
        .collect::<Result<BTreeSet<_>>>()?;
    for entry in &old.entries {
        if !allowed.contains(&entry.hash()?) {
            return Err(Error::Signature);
        }
    }
    let membership = Membership::from_entries(old.entries.iter().cloned())?;
    Ok(Some(membership.fold(vault, anchor)))
}

fn verify_old_join(old: &JoinInfo, roster: Option<&Roster>, anchor: &VerifyingKey) -> Result<()> {
    if let Some(roster) = roster {
        let signer = old.signer.unwrap_or(old.user_id);
        let owner = roster
            .active(&signer)
            .filter(|member| member.role == Role::Owner)
            .ok_or(Error::Signature)?;
        old.verify_signed_by(owner.key.public.signing())?;
        for revocation in &old.revocations {
            roster.verify_revocation(revocation)?;
        }
        Ok(())
    } else {
        old.verify(anchor)
    }
}

fn check_current_bounds(
    snapshot: &Checkpoint,
    reference: CheckpointRef,
    current: &JoinInfo,
    roster: Option<&Roster>,
) -> Result<()> {
    let writers: BTreeSet<_> = snapshot.records.iter().map(|r| r.record.device).collect();
    let auth = roster.map_or(current.user_public.signing() as &dyn Authority, |roster| {
        roster
    });
    for head in &snapshot.heads {
        let id = head.cert.device_id;
        auth.certify(&head.cert)?;
        let seq = if id == reference.writer {
            reference.frame.seq
        } else {
            head.cursor.seq
        };
        if current
            .revocations
            .iter()
            .any(|r| r.device_id == id && seq > r.accepted_until)
            || roster
                .and_then(|r| r.frame_bound(&head.cert))
                .is_some_and(|n| seq > n)
            || writers.contains(&id)
                && roster.is_some_and(|r| !r.may_write_at(&head.cert, head.cursor.seq))
        {
            return Err(Error::Signature);
        }
    }
    Ok(())
}
