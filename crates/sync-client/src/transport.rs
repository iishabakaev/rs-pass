//! What vault sync needs from a transport; folder and server implement it.

use std::collections::BTreeMap;

use rs_pass_model::DeviceId;
use rs_pass_sync_proto::{Authority, membership::Roster};
use rs_pass_sync_proto::{CheckpointRef, Cursor, DeviceCert, JoinInfo, LogRead, RetainedProof};

use crate::Result;

/// Result of reading one other device's log.
#[derive(Debug)]
pub struct Pulled {
    pub device: DeviceId,
    /// Verified frames after the known cursor, or why the log was refused (bad signature,
    /// rollback, fork). A refused log never advances its cursor.
    pub read: Result<LogRead>,
}

/// One vault's join file and device logs (`docs/tech/sync.md`). Blocking.
pub trait Transport {
    /// # Errors
    /// I/O, network or decode errors.
    fn read_join(&self) -> Result<Option<JoinInfo>>;

    /// Publish the join file of a new vault.
    ///
    /// # Errors
    /// [`crate::Error::JoinExists`] if another join file is there; I/O or network errors.
    fn write_join(&self, join: &JoinInfo) -> Result<()>;

    /// Replace the join file (revocations, key rotation).
    ///
    /// # Errors
    /// I/O or network errors; a server refuses an older or foreign join file.
    fn replace_join(&self, join: &JoinInfo) -> Result<()>;

    /// Latest signed activity snapshot. Older transports and peers return no snapshot.
    ///
    /// # Errors
    /// Transport or decoding errors.
    fn read_activity(&self, _: DeviceId, _: &Roster) -> Result<Option<Vec<u8>>> {
        Ok(None)
    }

    /// Store a snapshot and return the latest accepted version, or zero on an old peer.
    ///
    /// # Errors
    /// Transport or verification errors.
    fn publish_activity(&self, _: DeviceId, _: &Roster, _: &[u8]) -> Result<i64> {
        Ok(0)
    }

    /// Devices that have a log.
    ///
    /// # Errors
    /// I/O or network errors.
    fn devices(&self) -> Result<Vec<DeviceId>>;

    /// Append frames (from [`rs_pass_sync_proto::append_frame`], built on `expected`) to
    /// `device`'s log.
    ///
    /// # Errors
    /// [`crate::Error::Diverged`] if the log is not at `expected`; verification, I/O or
    /// network errors.
    fn push(
        &self,
        device: DeviceId,
        auth: &dyn Authority,
        expected: &Cursor,
        frames: &[Vec<u8>],
    ) -> Result<()>;

    /// Append another device's original signed frames as the authenticated sender.
    ///
    /// # Errors
    /// As [`Self::push`]. A relay additionally checks the forwarding device's write access.
    fn forward(
        &self,
        author: &DeviceCert,
        auth: &dyn Authority,
        expected: &Cursor,
        frames: &[Vec<u8>],
    ) -> Result<()> {
        self.push(author.device_id, auth, expected, frames)
    }

    /// Verified frames of one device's log after `known` (start if `None`).
    ///
    /// # Errors
    /// Verification ([`rs_pass_sync_proto::Error::Rollback`], `Fork`, signatures), I/O or
    /// network errors.
    fn read(
        &self,
        device: DeviceId,
        auth: &dyn Authority,
        known: Option<&Cursor>,
    ) -> Result<LogRead>;

    /// Read a suffix from a checkpoint-authenticated anchor.
    ///
    /// # Errors
    /// As [`Self::read`].
    fn read_anchored(
        &self,
        device: DeviceId,
        auth: &dyn Authority,
        known: &Cursor,
    ) -> Result<LogRead> {
        self.read(device, auth, Some(known))
    }

    /// Durable proof for the prefixes this destination has already removed.
    ///
    /// # Errors
    /// The proof could not be read or decoded.
    fn retained_checkpoint(&self) -> Result<Option<RetainedProof>> {
        Ok(None)
    }

    /// Persistently reclaim an authorized prefix without rewriting the signed tail.
    ///
    /// # Errors
    /// The destination does not support atomic reclamation or the current log changed.
    fn prune_own(
        &self,
        _: DeviceId,
        _: &dyn Authority,
        _: CheckpointRef,
        _: Cursor,
        _: Cursor,
        _: &RetainedProof,
    ) -> Result<bool> {
        Err(crate::io("reclaim log prefix")(
            std::io::ErrorKind::Unsupported.into(),
        ))
    }

    /// Initialize a missing author log at an independently verified retained base.
    ///
    /// # Errors
    /// The destination lacks sparse replica support or already has a conflicting log.
    fn seed_retained(
        &self,
        _: DeviceId,
        _: &dyn Authority,
        _: Cursor,
        _: &[u8],
        _: &RetainedProof,
    ) -> Result<()> {
        Err(crate::io("seed retained log")(
            std::io::ErrorKind::Unsupported.into(),
        ))
    }

    /// Every other device's log after its cursor in `known` (start if absent).
    ///
    /// # Errors
    /// Listing errors; per-device problems are in [`Pulled::read`].
    fn pull(
        &self,
        own: DeviceId,
        auth: &dyn Authority,
        known: &BTreeMap<DeviceId, Cursor>,
    ) -> Result<Vec<Pulled>> {
        Ok(self
            .devices()?
            .into_iter()
            .filter(|d| *d != own)
            .map(|device| Pulled {
                device,
                read: self.read(device, auth, known.get(&device)),
            })
            .collect())
    }
}
