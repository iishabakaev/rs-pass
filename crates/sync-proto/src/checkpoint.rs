//! A device-signed snapshot and the locator that lets a joiner skip its covered prefix.

mod ack;
mod recovery;
pub use ack::{AckQuorum, CheckpointAck};
pub use recovery::RetainedProof;

use std::collections::{BTreeMap, BTreeSet};

use minicbor::{Decode, Encode};
use rs_pass_crypto::Signature;
use rs_pass_model::{DeviceId, Record, Timestamp, VaultId};

use crate::cert::CertWire;
use crate::membership::{Entry, Role, Roster};
use crate::revoke::RevocationWire;
use crate::{Authority, Cursor, DeviceCert, DeviceRevocation, Error, Frame, Payload, Result};
use crate::{SignedRecord, Verified, format_error};

/// A hint carried alongside the signed join metadata. The fetched frame authenticates it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Encode, Decode)]
#[cbor(array)]
pub struct CheckpointRef {
    #[n(0)]
    pub writer: DeviceId,
    #[n(1)]
    pub before: Cursor,
    #[n(2)]
    pub frame: Cursor,
    #[n(3)]
    pub created: Timestamp,
}

impl CheckpointRef {
    /// Ordering among concurrent publications.
    #[must_use]
    pub fn order(self) -> (Timestamp, DeviceId, u64) {
        (self.created, self.writer, self.frame.seq)
    }
}

/// A certificate and the authenticated position covered for its log.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CheckpointHead {
    pub cert: DeviceCert,
    pub cursor: Cursor,
    /// The frame carrying this device's own member leave, if seen.
    pub left_at: Option<u64>,
}

/// The current encrypted item state and the authority under which it was gathered.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Checkpoint {
    pub created: Timestamp,
    pub epoch: u32,
    pub heads: Vec<CheckpointHead>,
    pub records: Vec<SignedRecord>,
    pub revocations: Vec<DeviceRevocation>,
    pub entries: Vec<Entry>,
}

#[derive(Encode, Decode)]
struct HeadWire {
    #[n(0)]
    cert: CertWire,
    #[n(1)]
    cursor: Cursor,
    #[n(2)]
    left_at: Option<u64>,
}

#[derive(Encode, Decode)]
struct RecordWire {
    #[n(0)]
    record: Record,
    #[n(1)]
    #[cbor(with = "minicbor::bytes")]
    signature: [u8; 64],
}

#[derive(Encode, Decode)]
#[cbor(map)]
struct CheckpointWire {
    #[n(0)]
    created: Timestamp,
    #[n(1)]
    epoch: u32,
    #[n(2)]
    heads: Vec<HeadWire>,
    #[n(3)]
    records: Vec<RecordWire>,
    #[n(4)]
    revocations: Vec<RevocationWire>,
    #[n(5)]
    entries: Vec<minicbor::bytes::ByteVec>,
}

impl Checkpoint {
    pub(crate) fn to_cbor(&self) -> Result<Vec<u8>> {
        let wire = CheckpointWire {
            created: self.created,
            epoch: self.epoch,
            heads: self
                .heads
                .iter()
                .map(|h| HeadWire {
                    cert: h.cert.to_wire(),
                    cursor: h.cursor,
                    left_at: h.left_at,
                })
                .collect(),
            records: self
                .records
                .iter()
                .map(|r| RecordWire {
                    record: r.record.clone(),
                    signature: r.signature.to_bytes(),
                })
                .collect(),
            revocations: self
                .revocations
                .iter()
                .map(DeviceRevocation::to_wire)
                .collect(),
            entries: self
                .entries
                .iter()
                .map(|e| e.to_cbor().map(Into::into))
                .collect::<Result<_>>()?,
        };
        minicbor::to_vec(wire).map_err(|_| format_error("checkpoint", "cannot encode"))
    }

    pub(crate) fn from_cbor(bytes: &[u8]) -> Result<Self> {
        let wire: CheckpointWire =
            minicbor::decode(bytes).map_err(|e| crate::decode_error("checkpoint", &e))?;
        Ok(Self {
            created: wire.created,
            epoch: wire.epoch,
            heads: wire
                .heads
                .into_iter()
                .map(|h| {
                    Ok(CheckpointHead {
                        cert: DeviceCert::from_wire(&h.cert)?,
                        cursor: h.cursor,
                        left_at: h.left_at,
                    })
                })
                .collect::<Result<_>>()?,
            records: wire
                .records
                .into_iter()
                .map(|r| SignedRecord {
                    record: r.record,
                    signature: Signature::from_bytes(&r.signature),
                })
                .collect(),
            revocations: wire
                .revocations
                .iter()
                .map(DeviceRevocation::from_wire)
                .collect(),
            entries: wire
                .entries
                .iter()
                .map(|e| Entry::from_cbor(e))
                .collect::<Result<_>>()?,
        })
    }
}

impl Verified<Frame> {
    /// Verify the inner snapshot against current, independently verified join metadata.
    ///
    /// # Errors
    /// A malformed snapshot, an invalid signer or certificate, an untrusted covered head,
    /// or an invalid record or authority proof.
    pub fn into_checkpoint(
        self,
        auth: &dyn Authority,
        roster: Option<&Roster>,
        join: &crate::JoinInfo,
        cert: &DeviceCert,
    ) -> Result<Verified<Checkpoint>> {
        let frame = self.into_inner();
        let Payload::Checkpoint(checkpoint) = frame.payload else {
            return Err(format_error("checkpoint", "wrong frame kind"));
        };
        checkpoint.verify(
            auth,
            roster,
            join,
            cert,
            frame.vault_id,
            Cursor {
                seq: frame.seq.checked_sub(1).ok_or(Error::Signature)?,
                hash: frame.prev,
            },
        )?;
        Ok(Verified::new(*checkpoint))
    }
}

impl Verified<Checkpoint> {
    /// Records whose original device signatures were checked together with the snapshot.
    pub fn records(&self) -> impl Iterator<Item = Verified<SignedRecord>> + '_ {
        self.records.iter().cloned().map(Verified::new)
    }
}

impl Checkpoint {
    /// Check a snapshot before signing it, or after checking its writer's frame signature.
    ///
    /// # Errors
    /// Invalid records, certificates, coverage or authority.
    pub fn verify(
        &self,
        auth: &dyn Authority,
        roster: Option<&Roster>,
        join: &crate::JoinInfo,
        cert: &DeviceCert,
        vault: VaultId,
        before: Cursor,
    ) -> Result<()> {
        if self.epoch != join.epoch
            || self.entries.len() != join.entries.len()
            || self.revocations.len() != join.revocations.len()
            || !self
                .revocations
                .iter()
                .all(|r| join.revocations.contains(r))
            || !join
                .revocations
                .iter()
                .all(|r| self.revocations.contains(r))
        {
            return Err(Error::Signature);
        }
        let entries = join
            .entries
            .iter()
            .map(Entry::hash)
            .collect::<Result<BTreeSet<_>>>()?;
        let covered = self
            .entries
            .iter()
            .map(Entry::hash)
            .collect::<Result<BTreeSet<_>>>()?;
        if entries != covered {
            return Err(Error::Signature);
        }
        let heads = check_heads(self, auth, roster, &join.revocations)?;
        let writer = heads.get(&cert.device_id).ok_or(Error::Signature)?;
        if writer.cert != *cert
            || writer.cursor != before
            || writer.left_at.is_some()
            || join
                .revocations
                .iter()
                .any(|r| r.device_id == cert.device_id)
            || roster.is_some_and(|r| !r.checkpoint_owner(&writer.cert))
        {
            return Err(Error::Signature);
        }
        check_records(self, &heads, roster, vault)
    }
}

fn check_heads<'a>(
    checkpoint: &'a Checkpoint,
    auth: &dyn Authority,
    roster: Option<&Roster>,
    revocations: &[DeviceRevocation],
) -> Result<BTreeMap<DeviceId, &'a CheckpointHead>> {
    for r in &checkpoint.revocations {
        auth.verify_revocation(r)?;
    }
    let mut heads = BTreeMap::new();
    for h in &checkpoint.heads {
        auth.certify(&h.cert)?;
        let id = h.cert.device_id;
        let capped = revocations
            .iter()
            .chain(&checkpoint.revocations)
            .any(|r| r.device_id == id && h.cursor.seq > r.accepted_until)
            || roster
                .and_then(|r| r.frame_bound(&h.cert))
                .is_some_and(|n| h.cursor.seq > n)
            || h.left_at.is_some_and(|n| n != h.cursor.seq);
        if capped || h.cursor.seq == 0 || heads.insert(id, h).is_some() {
            return Err(Error::Signature);
        }
    }
    Ok(heads)
}

fn check_records(
    checkpoint: &Checkpoint,
    heads: &BTreeMap<DeviceId, &CheckpointHead>,
    roster: Option<&Roster>,
    vault: VaultId,
) -> Result<()> {
    let mut items = BTreeSet::new();
    let writers: BTreeSet<_> = heads
        .iter()
        .filter(|(_, head)| roster.is_none_or(|r| r.may_write_at(&head.cert, head.cursor.seq)))
        .map(|(id, _)| *id)
        .collect();
    for signed in &checkpoint.records {
        let r = &signed.record;
        let head = heads.get(&r.device).ok_or(Error::Signature)?;
        if r.vault_id != vault || !items.insert(r.id) || !writers.contains(&r.device) {
            return Err(Error::Signature);
        }
        signed.verify(&head.cert.device_key)?;
    }
    Ok(())
}

impl Roster {
    /// Current owners with current device certificates can publish checkpoints.
    #[must_use]
    pub fn checkpoint_owner(&self, cert: &DeviceCert) -> bool {
        self.cert_member(cert).is_some_and(|m| {
            !m.removed && m.role == Role::Owner && cert.verify(m.key.public.signing()).is_ok()
        })
    }
}
