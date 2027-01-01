//! Device revocation: the user signing key withdraws a device certificate.

use minicbor::{Decode, Encode};
use rs_pass_crypto::{Purpose, Signature, SigningKey, VerifyingKey};
use rs_pass_model::{DeviceId, Timestamp};

use crate::{Error, Result, format_error};

/// "Frames of `device_id` after `accepted_until` are not accepted."
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceRevocation {
    pub device_id: DeviceId,
    /// Last frame seq of the revoked device's log the revoker had merged.
    pub accepted_until: u64,
    pub revoked_at: Timestamp,
    signature: Signature,
}

#[derive(Encode, Decode)]
#[cbor(map)]
struct Body {
    #[n(0)]
    device_id: DeviceId,
    #[n(1)]
    accepted_until: u64,
    #[n(2)]
    revoked_at: Timestamp,
}

#[derive(Debug, Clone, Encode, Decode)]
#[cbor(map)]
pub(crate) struct RevocationWire {
    #[n(0)]
    device_id: DeviceId,
    #[n(1)]
    accepted_until: u64,
    #[n(2)]
    revoked_at: Timestamp,
    #[n(3)]
    #[cbor(with = "minicbor::bytes")]
    signature: [u8; 64],
}

fn body(device_id: DeviceId, accepted_until: u64, revoked_at: Timestamp) -> Result<Vec<u8>> {
    minicbor::to_vec(Body {
        device_id,
        accepted_until,
        revoked_at,
    })
    .map_err(|_| format_error("revocation", "cannot encode"))
}

impl DeviceRevocation {
    /// # Errors
    /// [`Error::Format`] only on an encoder bug.
    pub fn issue(
        user: &SigningKey,
        device_id: DeviceId,
        accepted_until: u64,
        revoked_at: Timestamp,
    ) -> Result<Self> {
        let signature = user.sign(
            Purpose::DeviceRevoke,
            &body(device_id, accepted_until, revoked_at)?,
        );
        Ok(Self {
            device_id,
            accepted_until,
            revoked_at,
            signature,
        })
    }

    /// # Errors
    /// [`Error::Signature`] unless signed by `user`.
    pub fn verify(&self, user: &VerifyingKey) -> Result<()> {
        let bytes = body(self.device_id, self.accepted_until, self.revoked_at)?;
        user.verify(Purpose::DeviceRevoke, &bytes, &self.signature)
            .map_err(|_| Error::Signature)
    }

    pub(crate) fn to_wire(&self) -> RevocationWire {
        RevocationWire {
            device_id: self.device_id,
            accepted_until: self.accepted_until,
            revoked_at: self.revoked_at,
            signature: self.signature.to_bytes(),
        }
    }

    pub(crate) fn from_wire(wire: &RevocationWire) -> Self {
        Self {
            device_id: wire.device_id,
            accepted_until: wire.accepted_until,
            revoked_at: wire.revoked_at,
            signature: Signature::from_bytes(&wire.signature),
        }
    }

    /// # Errors
    /// [`Error::Format`] only on an encoder bug.
    pub fn to_cbor(&self) -> Result<Vec<u8>> {
        minicbor::to_vec(self.to_wire()).map_err(|_| format_error("revocation", "cannot encode"))
    }

    /// Parse only; [`Self::verify`] before trusting.
    ///
    /// # Errors
    /// [`Error::Format`] on malformed input.
    pub fn from_cbor(bytes: &[u8]) -> Result<Self> {
        let wire: RevocationWire =
            minicbor::decode(bytes).map_err(|e| crate::decode_error("revocation", &e))?;
        Ok(Self::from_wire(&wire))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn verifies_only_under_user_and_unaltered() -> Result<()> {
        let user = SigningKey::generate()?;
        let r = DeviceRevocation::issue(&user, DeviceId::new_random(), 7, Timestamp(1))?;
        let back = DeviceRevocation::from_cbor(&r.to_cbor()?)?;
        back.verify(&user.verifying_key())?;
        assert!(
            back.verify(&SigningKey::generate()?.verifying_key())
                .is_err()
        );
        let mut later = back.clone();
        later.accepted_until = 99;
        assert!(later.verify(&user.verifying_key()).is_err());
        Ok(())
    }
}
