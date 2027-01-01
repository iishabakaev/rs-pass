//! Device certificate: device signing key endorsed by the user signing key.

use minicbor::{Decode, Encode};
use rs_pass_crypto::{Purpose, Signature, SigningKey, VerifyingKey};
use rs_pass_model::{DeviceId, Timestamp};

use crate::{Error, Result, format_error};

/// Signed statement "device `device_id` signs with `device_key`".
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceCert {
    pub device_id: DeviceId,
    pub device_key: VerifyingKey,
    pub created: Timestamp,
    /// Shown in the device list.
    pub name: Option<String>,
    /// `std::env::consts::OS` of the device.
    pub platform: Option<String>,
    /// Member whose user key signed this; `None` = the vault creator (single-user vaults,
    /// `docs/tech/sharing.md` § Verification).
    pub user_id: Option<[u8; 16]>,
    signature: Signature,
}

/// Signed part of the certificate.
#[derive(Encode, Decode)]
#[cbor(map)]
struct CertBody {
    #[n(0)]
    device_id: DeviceId,
    #[n(1)]
    #[cbor(with = "minicbor::bytes")]
    device_key: [u8; 32],
    #[n(2)]
    created: Timestamp,
    #[n(4)]
    name: Option<String>,
    #[n(5)]
    platform: Option<String>,
    #[n(6)]
    #[cbor(with = "minicbor::bytes")]
    user_id: Option<[u8; 16]>,
}

/// Wire form: body fields plus signature.
#[derive(Encode, Decode)]
#[cbor(map)]
pub(crate) struct CertWire {
    #[n(0)]
    device_id: DeviceId,
    #[n(1)]
    #[cbor(with = "minicbor::bytes")]
    device_key: [u8; 32],
    #[n(2)]
    created: Timestamp,
    #[n(3)]
    #[cbor(with = "minicbor::bytes")]
    signature: [u8; 64],
    #[n(4)]
    name: Option<String>,
    #[n(5)]
    platform: Option<String>,
    #[n(6)]
    #[cbor(with = "minicbor::bytes")]
    user_id: Option<[u8; 16]>,
}

/// Unsigned certificate fields.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceLabel {
    pub name: Option<String>,
    pub platform: Option<String>,
}

impl DeviceLabel {
    /// Platform of the running build, no name.
    #[must_use]
    pub fn this_platform(name: Option<String>) -> Self {
        Self {
            name,
            platform: Some(std::env::consts::OS.to_owned()),
        }
    }
}

fn body_bytes(
    device_id: DeviceId,
    device_key: &VerifyingKey,
    created: Timestamp,
    label: &DeviceLabel,
    user_id: Option<[u8; 16]>,
) -> Result<Vec<u8>> {
    let body = CertBody {
        device_id,
        device_key: device_key.to_bytes(),
        created,
        name: label.name.clone(),
        platform: label.platform.clone(),
        user_id,
    };
    minicbor::to_vec(&body).map_err(|_| format_error("device certificate", "cannot encode"))
}

impl DeviceCert {
    /// Certify `device_key` for `device_id` with the user signing key.
    ///
    /// # Errors
    /// [`Error::Format`] only on an encoder bug.
    pub fn issue(
        user: &SigningKey,
        device_id: DeviceId,
        device_key: &VerifyingKey,
        created: Timestamp,
        label: DeviceLabel,
    ) -> Result<Self> {
        Self::issue_as(user, None, device_id, device_key, created, label)
    }

    /// [`Self::issue`] naming the member `user_id` whose key signs (shared vaults).
    ///
    /// # Errors
    /// [`Error::Format`] only on an encoder bug.
    pub fn issue_as(
        user: &SigningKey,
        user_id: Option<[u8; 16]>,
        device_id: DeviceId,
        device_key: &VerifyingKey,
        created: Timestamp,
        label: DeviceLabel,
    ) -> Result<Self> {
        let body = body_bytes(device_id, device_key, created, &label, user_id)?;
        Ok(Self {
            device_id,
            device_key: *device_key,
            created,
            name: label.name,
            platform: label.platform,
            user_id,
            signature: user.sign(Purpose::DeviceCert, &body),
        })
    }

    /// # Errors
    /// [`Error::Signature`] unless signed by `user_key`.
    pub fn verify(&self, user_key: &VerifyingKey) -> Result<()> {
        let label = DeviceLabel {
            name: self.name.clone(),
            platform: self.platform.clone(),
        };
        let body = body_bytes(
            self.device_id,
            &self.device_key,
            self.created,
            &label,
            self.user_id,
        )?;
        user_key
            .verify(Purpose::DeviceCert, &body, &self.signature)
            .map_err(|_| Error::Signature)
    }

    pub(crate) fn to_wire(&self) -> CertWire {
        CertWire {
            device_id: self.device_id,
            device_key: self.device_key.to_bytes(),
            created: self.created,
            signature: self.signature.to_bytes(),
            name: self.name.clone(),
            platform: self.platform.clone(),
            user_id: self.user_id,
        }
    }

    pub(crate) fn from_wire(wire: &CertWire) -> Result<Self> {
        Ok(Self {
            device_id: wire.device_id,
            device_key: VerifyingKey::from_bytes(&wire.device_key)
                .map_err(|_| format_error("device certificate", "invalid device key"))?,
            created: wire.created,
            name: wire.name.clone(),
            platform: wire.platform.clone(),
            user_id: wire.user_id,
            signature: Signature::from_bytes(&wire.signature),
        })
    }

    /// # Errors
    /// [`Error::Format`] only on an encoder bug.
    pub fn to_cbor(&self) -> Result<Vec<u8>> {
        minicbor::to_vec(self.to_wire())
            .map_err(|_| format_error("device certificate", "cannot encode"))
    }

    /// Parse only; call [`Self::verify`] before trusting it.
    ///
    /// # Errors
    /// [`Error::Format`] on malformed input.
    pub fn from_cbor(bytes: &[u8]) -> Result<Self> {
        let wire: CertWire =
            minicbor::decode(bytes).map_err(|e| crate::decode_error("device certificate", &e))?;
        Self::from_wire(&wire)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cert_verifies_only_under_issuing_user() -> Result<()> {
        let user = SigningKey::generate()?;
        let device = SigningKey::generate()?;
        let cert = DeviceCert::issue(
            &user,
            DeviceId::new_random(),
            &device.verifying_key(),
            Timestamp(5),
            DeviceLabel::this_platform(None),
        )?;
        let back = DeviceCert::from_cbor(&cert.to_cbor()?)?;
        assert_eq!(back, cert);
        back.verify(&user.verifying_key())?;
        assert!(
            back.verify(&SigningKey::generate()?.verifying_key())
                .is_err()
        );
        Ok(())
    }

    #[test]
    fn altered_cert_fails() -> Result<()> {
        let user = SigningKey::generate()?;
        let device = SigningKey::generate()?;
        let mut cert = DeviceCert::issue(
            &user,
            DeviceId::new_random(),
            &device.verifying_key(),
            Timestamp(5),
            DeviceLabel::this_platform(None),
        )?;
        cert.device_id = DeviceId::new_random();
        assert!(matches!(
            cert.verify(&user.verifying_key()),
            Err(Error::Signature)
        ));
        Ok(())
    }
}
