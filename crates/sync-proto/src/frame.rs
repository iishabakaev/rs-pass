//! Signed log frame: `len(u32 LE) || body || signature(64)`.

use minicbor::{Decode, Encode};
use rs_pass_crypto::{Purpose, Signature, SigningKey, VerifyingKey};
use rs_pass_model::{DeviceId, Record, VaultId};
use sha2::{Digest, Sha256};

use crate::cert::{CertWire, DeviceCert};
use crate::revoke::{DeviceRevocation, RevocationWire};
use crate::{Error, Result, format_error};

/// Largest accepted frame body.
pub(crate) const MAX_BODY: usize = 16 * 1024 * 1024;
pub(crate) const SIG_LEN: usize = 64;

/// Record with its author's signature (purpose `record` over `Record::to_cbor`), so a
/// receiver can store it and re-verify it later without the log.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedRecord {
    pub record: Record,
    pub signature: Signature,
}

impl SignedRecord {
    /// # Errors
    /// [`Error::Model`] only on an encoder bug.
    pub fn sign(device_key: &SigningKey, record: Record) -> Result<Self> {
        let signature = device_key.sign(Purpose::Record, &record.to_cbor()?);
        Ok(Self { record, signature })
    }

    /// # Errors
    /// [`Error::Signature`] unless signed by `device_key`.
    pub fn verify(&self, device_key: &VerifyingKey) -> Result<()> {
        device_key
            .verify(Purpose::Record, &self.record.to_cbor()?, &self.signature)
            .map_err(|_| Error::Signature)
    }
}

/// What a frame carries.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Payload {
    /// First frame of every log.
    DeviceCert(DeviceCert),
    Record(SignedRecord),
    /// User-signed revocation of another device.
    Revocation(DeviceRevocation),
    /// Membership log entry (`docs/tech/sharing.md` § Where entries live).
    Membership(Box<crate::membership::Entry>),
    /// Owner-authenticated seed for joining without replaying the covered prefix.
    Checkpoint(Box<crate::Checkpoint>),
}

#[derive(Encode, Decode)]
#[cbor(flat)]
enum PayloadWire {
    #[n(0)]
    DeviceCert(#[n(0)] CertWire),
    #[n(1)]
    Record(
        #[n(0)] Record,
        #[n(1)]
        #[cbor(with = "minicbor::bytes")]
        [u8; SIG_LEN],
    ),
    #[n(2)]
    Revocation(#[n(0)] RevocationWire),
    #[n(3)]
    Membership(
        #[n(0)]
        #[cbor(with = "minicbor::bytes")]
        Vec<u8>,
    ),
    #[n(4)]
    Checkpoint(
        #[n(0)]
        #[cbor(with = "minicbor::bytes")]
        Vec<u8>,
    ),
}

/// Decoded, verified frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Frame {
    pub vault_id: VaultId,
    pub device_id: DeviceId,
    /// 1-based, +1 per frame.
    pub seq: u64,
    /// SHA-256 of the previous frame body; zeros for `seq == 1`.
    pub prev: [u8; 32],
    pub payload: Payload,
}

#[derive(Encode, Decode)]
#[cbor(map)]
struct FrameBody {
    #[n(0)]
    vault_id: VaultId,
    #[n(1)]
    device_id: DeviceId,
    #[n(2)]
    seq: u64,
    #[n(3)]
    #[cbor(with = "minicbor::bytes")]
    prev: [u8; 32],
    #[n(4)]
    payload: PayloadWire,
}

pub(crate) fn body_hash(body: &[u8]) -> [u8; 32] {
    Sha256::digest(body).into()
}

impl Frame {
    pub(crate) fn encode_body(&self) -> Result<Vec<u8>> {
        let payload = match &self.payload {
            Payload::DeviceCert(cert) => PayloadWire::DeviceCert(cert.to_wire()),
            Payload::Record(r) => PayloadWire::Record(r.record.clone(), r.signature.to_bytes()),
            Payload::Revocation(r) => PayloadWire::Revocation(r.to_wire()),
            Payload::Membership(e) => PayloadWire::Membership(e.to_cbor()?),
            Payload::Checkpoint(checkpoint) => PayloadWire::Checkpoint(checkpoint.to_cbor()?),
        };
        let body = FrameBody {
            vault_id: self.vault_id,
            device_id: self.device_id,
            seq: self.seq,
            prev: self.prev,
            payload,
        };
        let bytes = minicbor::to_vec(&body).map_err(|_| format_error("frame", "cannot encode"))?;
        if bytes.len() > MAX_BODY {
            return Err(format_error("frame", "body exceeds 16 MiB"));
        }
        Ok(bytes)
    }

    pub(crate) fn decode_body(body: &[u8]) -> Result<Self> {
        let wire: FrameBody =
            minicbor::decode(body).map_err(|e| crate::decode_error("frame", &e))?;
        let payload = match wire.payload {
            PayloadWire::DeviceCert(cert) => Payload::DeviceCert(DeviceCert::from_wire(&cert)?),
            PayloadWire::Record(record, sig) => Payload::Record(SignedRecord {
                record,
                signature: Signature::from_bytes(&sig),
            }),
            PayloadWire::Revocation(r) => Payload::Revocation(DeviceRevocation::from_wire(&r)),
            PayloadWire::Membership(bytes) => {
                Payload::Membership(Box::new(crate::membership::Entry::from_cbor(&bytes)?))
            }
            PayloadWire::Checkpoint(bytes) => {
                Payload::Checkpoint(Box::new(crate::Checkpoint::from_cbor(&bytes)?))
            }
        };
        Ok(Self {
            vault_id: wire.vault_id,
            device_id: wire.device_id,
            seq: wire.seq,
            prev: wire.prev,
            payload,
        })
    }

    /// Wire bytes and body hash.
    pub(crate) fn seal(&self, device_key: &SigningKey) -> Result<(Vec<u8>, [u8; 32])> {
        let body = self.encode_body()?;
        let len = u32::try_from(body.len()).map_err(|_| format_error("frame", "body too large"))?;
        let signature = device_key.sign(Purpose::LogFrame, &body);
        let hash = body_hash(&body);
        let bytes = [&len.to_le_bytes()[..], &body, &signature.to_bytes()].concat();
        Ok((bytes, hash))
    }
}

pub(crate) fn verify_body(
    key: &VerifyingKey,
    body: &[u8],
    signature: &[u8; SIG_LEN],
) -> Result<()> {
    key.verify(Purpose::LogFrame, body, &Signature::from_bytes(signature))
        .map_err(|_| Error::Signature)
}

#[cfg(test)]
mod tests {
    use rs_pass_model::{DeviceId, VaultId};

    use super::*;

    #[test]
    fn unknown_payload_kind_is_newer_format() -> Result<()> {
        let mut e = minicbor::Encoder::new(Vec::new());
        let bad = |_| format_error("test", "encode");
        e.map(5).map_err(bad)?;
        e.u8(0)
            .and_then(|e| e.encode(VaultId::new_random()))
            .map_err(bad)?;
        e.u8(1)
            .and_then(|e| e.encode(DeviceId::new_random()))
            .map_err(bad)?;
        e.u8(2).and_then(|e| e.u64(1)).map_err(bad)?;
        e.u8(3).and_then(|e| e.bytes(&[0; 32])).map_err(bad)?;
        // A payload kind this build does not know: `[kind, fields…]`.
        e.u8(4)
            .and_then(|e| e.array(2))
            .and_then(|e| e.u32(99))
            .and_then(|e| e.u8(0))
            .map_err(bad)?;
        let body = e.into_writer();
        assert!(matches!(
            Frame::decode_body(&body),
            Err(Error::NewerFormat("frame"))
        ));
        Ok(())
    }
}
