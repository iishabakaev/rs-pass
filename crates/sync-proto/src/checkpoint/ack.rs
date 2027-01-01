//! Device receipts for an exact authenticated checkpoint.

use std::collections::{BTreeMap, BTreeSet};

use minicbor::{Decode, Encode};
use rs_pass_crypto::{Purpose, Signature, SigningKey};
use rs_pass_model::{DeviceId, VaultId};

use crate::membership::Roster;
use crate::{Authority, CheckpointRef, DeviceCert, Error, Result, format_error};

/// Signature scope. The checkpoint frame hash commits to its entire coverage vector.
#[derive(Debug, Clone, PartialEq, Eq, Encode, Decode)]
#[cbor(map)]
pub struct ReceiptBody {
    #[n(0)]
    vault: VaultId,
    #[n(1)]
    checkpoint: CheckpointRef,
    #[n(2)]
    device: DeviceId,
    /// Devices known to the signer, including enrolled devices without frames.
    #[n(3)]
    enrolled: Vec<DeviceId>,
}

/// A device-signed acknowledgment, separate from the device's original record chain.
#[derive(Debug, Clone, PartialEq, Eq, Encode, Decode)]
#[cbor(map)]
pub struct CheckpointAck {
    #[n(0)]
    body: ReceiptBody,
    #[n(1)]
    #[cbor(with = "minicbor::bytes")]
    signature: [u8; 64],
}

impl CheckpointAck {
    /// Sign once the vault has committed every covered cursor.
    ///
    /// # Errors
    /// An encoding failure.
    pub fn issue(
        key: &SigningKey,
        vault: VaultId,
        checkpoint: CheckpointRef,
        device: DeviceId,
        enrolled: impl IntoIterator<Item = DeviceId>,
    ) -> Result<Self> {
        let enrolled: BTreeSet<_> = enrolled.into_iter().chain([device]).collect();
        let body = ReceiptBody {
            vault,
            checkpoint,
            device,
            enrolled: enrolled.into_iter().collect(),
        };
        let signature = key.sign(Purpose::CheckpointAck, &encode(&body)?).to_bytes();
        Ok(Self { body, signature })
    }

    #[must_use]
    pub fn device(&self) -> DeviceId {
        self.body.device
    }

    #[must_use]
    pub fn checkpoint(&self) -> CheckpointRef {
        self.body.checkpoint
    }

    #[must_use]
    pub fn enrolled(&self) -> &[DeviceId] {
        &self.body.enrolled
    }

    /// Verify one receipt in the expected vault and checkpoint scope.
    ///
    /// # Errors
    /// Invalid scope, enrollment list, certificate or signature.
    pub fn verify(
        &self,
        vault: VaultId,
        checkpoint: CheckpointRef,
        cert: &DeviceCert,
        auth: &dyn Authority,
    ) -> Result<()> {
        let body = &self.body;
        if body.vault != vault
            || body.checkpoint != checkpoint
            || body.device != cert.device_id
            || body.enrolled.binary_search(&body.device).is_err()
            || body.enrolled.windows(2).any(|pair| pair[0] >= pair[1])
        {
            return Err(Error::Signature);
        }
        auth.certify(cert)?;
        cert.device_key
            .verify(
                Purpose::CheckpointAck,
                &encode(body)?,
                &Signature::from_bytes(&self.signature),
            )
            .map_err(|_| Error::Signature)
    }
}

fn encode(body: &ReceiptBody) -> Result<Vec<u8>> {
    minicbor::to_vec(body).map_err(|_| format_error("checkpoint receipt", "cannot encode"))
}

/// Checkpoint scope and the authority and device inventory used when reclaiming a prefix.
pub struct AckQuorum<'a> {
    pub vault: VaultId,
    pub checkpoint: CheckpointRef,
    pub auth: &'a dyn Authority,
    pub roster: Option<&'a Roster>,
    pub revocations: &'a [crate::DeviceRevocation],
    /// Inventory from both the receiving transport and the local vault, including devices
    /// that have enrolled but have no log. Only authenticated removals can waive a receipt.
    pub enrolled: &'a BTreeMap<DeviceId, DeviceCert>,
}

impl AckQuorum<'_> {
    /// Require every active enrolled device to acknowledge. A receipt can expand the required
    /// set but cannot erase another device from it. Unknown enrolled IDs prevent pruning.
    ///
    /// # Errors
    /// A required receipt is missing, invalid or belongs to a different checkpoint.
    pub fn verify(&self, receipts: &[CheckpointAck]) -> Result<()> {
        let mut required: BTreeSet<_> = self.enrolled.keys().copied().collect();
        for (id, cert) in self.enrolled {
            if *id != cert.device_id {
                return Err(Error::Signature);
            }
            self.auth.certify(cert)?;
        }
        for revocation in self.revocations {
            self.auth.verify_revocation(revocation)?;
        }
        required.insert(self.checkpoint.writer);
        let mut signed = BTreeSet::new();
        for ack in receipts {
            let id = ack.device();
            let cert = self.enrolled.get(&id).ok_or(Error::Signature)?;
            if self.retired(id, cert) {
                continue;
            }
            ack.verify(self.vault, self.checkpoint, cert, self.auth)?;
            required.extend(ack.body.enrolled.iter().copied());
            signed.insert(id);
        }
        for id in required {
            let cert = self.enrolled.get(&id).ok_or(Error::Signature)?;
            if !self.retired(id, cert) && !signed.contains(&id) {
                return Err(Error::Signature);
            }
        }
        if !signed.contains(&self.checkpoint.writer) {
            return Err(Error::Signature);
        }
        Ok(())
    }

    fn retired(&self, id: DeviceId, cert: &DeviceCert) -> bool {
        self.revocations.iter().any(|r| r.device_id == id)
            || self
                .roster
                .and_then(|roster| roster.cert_member(cert))
                .is_some_and(|member| member.removed)
    }
}

impl std::fmt::Debug for AckQuorum<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AckQuorum")
            .field("vault", &self.vault)
            .field("checkpoint", &self.checkpoint)
            .field("enrolled", &self.enrolled.keys())
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use rs_pass_model::Timestamp;

    use super::*;
    use crate::{Cursor, DeviceLabel};

    #[test]
    fn signed_checkpoint_quorum_requires_offline_certified_devices_and_exact_scope() -> Result<()> {
        let user = SigningKey::generate()?;
        let owner_key = SigningKey::generate()?;
        let offline_key = SigningKey::generate()?;
        let owner = DeviceId::new_random();
        let offline = DeviceId::new_random();
        let vault = VaultId::new_random();
        let reference = CheckpointRef {
            writer: owner,
            before: Cursor {
                seq: 2,
                hash: [7; 32],
            },
            frame: Cursor {
                seq: 3,
                hash: [8; 32],
            },
            created: Timestamp(1),
        };
        let enrolled = [(owner, &owner_key), (offline, &offline_key)]
            .into_iter()
            .map(|(id, key)| {
                Ok((
                    id,
                    DeviceCert::issue(
                        &user,
                        id,
                        &key.verifying_key(),
                        Timestamp(1),
                        DeviceLabel::this_platform(None),
                    )?,
                ))
            })
            .collect::<Result<BTreeMap<_, _>>>()?;
        let auth = user.verifying_key();
        let quorum = AckQuorum {
            vault,
            checkpoint: reference,
            auth: &auth,
            roster: None,
            revocations: &[],
            enrolled: &enrolled,
        };
        let first = CheckpointAck::issue(&owner_key, vault, reference, owner, [offline])?;
        assert!(quorum.verify(std::slice::from_ref(&first)).is_err());
        let stale = CheckpointRef {
            frame: Cursor {
                hash: [9; 32],
                ..reference.frame
            },
            ..reference
        };
        let stale = CheckpointAck::issue(&offline_key, vault, stale, offline, [owner])?;
        assert!(quorum.verify(&[first.clone(), stale]).is_err());
        let latest = CheckpointAck::issue(&offline_key, vault, reference, offline, [owner])?;
        quorum.verify(&[first, latest])?;
        Ok(())
    }
}
