use core::{fmt, ops::Deref};

use minicbor::bytes::{ByteArray, ByteSlice};
use rs_pass_crypto::{
    Purpose,
    signature_v2::{Signature, SignerId, SigningKey, VerifyingKey},
};
use rs_pass_model::{DeviceId, Timestamp};
use sha2::{Digest, Sha256};

use super::{Scope, WireScope, wire};
use crate::{DeviceLabel, Error, Result, format_error};

const WHAT: &str = "v2 device certificate";
/// Maximum size of the complete certificate packet in bytes.
pub const MAX_CERT: usize = 8 * 1024;

type WireCert<'a> = (
    WireScope,
    ByteArray<16>,
    DeviceId,
    &'a ByteSlice,
    Timestamp,
    Option<&'a str>,
    Option<&'a str>,
    Option<ByteArray<32>>,
);

#[derive(Clone, PartialEq, Eq)]
struct Claim {
    scope: Scope,
    owner: [u8; 16],
    device_id: DeviceId,
    device_key: VerifyingKey,
    created: Timestamp,
    label: DeviceLabel,
    endpoint: Option<[u8; 32]>,
}

impl Claim {
    fn body(&self) -> Result<Vec<u8>> {
        let body = (
            self.scope,
            ByteArray::from(self.owner),
            self.device_id,
            wire::bytes(self.device_key.as_bytes()),
            self.created,
            self.label.name.as_deref(),
            self.label.platform.as_deref(),
            self.endpoint.map(ByteArray::from),
        );
        // The pair and its two bstr headers take 1 + 3 + 3 bytes at this limit.
        if minicbor::len(body) > MAX_CERT - Signature::LEN - 7 {
            return Err(format_error(WHAT, "packet exceeds 8 KiB"));
        }
        wire::encode(body)
    }
}

/// A parsed certificate is untrusted until [verified](Self::verify).
#[derive(Clone, PartialEq, Eq)]
pub struct DeviceCert {
    claim: Claim,
    signature: Signature,
}

impl fmt::Debug for DeviceCert {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DeviceCert")
            .field("device_id", &self.claim.device_id)
            .finish_non_exhaustive()
    }
}

impl DeviceCert {
    /// Certify a separate device key under the named owner's signing key.
    ///
    /// # Errors
    /// Oversized packet, reused owner key, wrong signer identity or signing failure.
    pub fn issue(
        scope: &Scope,
        (owner, user): ([u8; 16], &SigningKey),
        device_id: DeviceId,
        device_key: &VerifyingKey,
        created: Timestamp,
        label: DeviceLabel,
        endpoint: Option<[u8; 32]>,
    ) -> Result<Self> {
        if user.verifying_key() == *device_key {
            return Err(Error::Signature);
        }
        let claim = Claim {
            scope: *scope,
            owner,
            device_id,
            device_key: device_key.clone(),
            created,
            label,
            endpoint,
        };
        let signature = wire::sign(
            user,
            SignerId::User(owner),
            Purpose::DeviceCert,
            &claim.body()?,
        )?;
        Ok(Self { claim, signature })
    }

    /// Parse in the expected scope. No authority is granted by decoding.
    ///
    /// # Errors
    /// Malformed, oversized, noncanonical or differently scoped certificate.
    pub fn from_cbor(bytes: &[u8], scope: &Scope) -> Result<Self> {
        let (body, signature) = wire::unpack(WHAT, bytes, MAX_CERT)?;
        let (found, owner, device_id, key, created, name, platform, endpoint): WireCert<'_> =
            wire::decode(WHAT, body)?;
        scope.check(found)?;
        Ok(Self {
            claim: Claim {
                scope: *scope,
                owner: *owner,
                device_id,
                device_key: VerifyingKey::from_bytes(key)?,
                created,
                label: DeviceLabel {
                    name: name.map(str::to_owned),
                    platform: platform.map(str::to_owned),
                },
                endpoint: endpoint.map(Into::into),
            },
            signature: Signature::from_bytes(signature)?,
        })
    }

    /// Serialize with the original signature.
    ///
    /// # Errors
    /// Failure to encode the bounded packet.
    pub fn to_cbor(&self) -> Result<Vec<u8>> {
        wire::packet(&self.claim.body()?, &self.signature)
    }

    /// Digest for the signed vault header, including the original signature.
    ///
    /// # Errors
    /// As for [serialization](Self::to_cbor).
    pub fn packet_digest(&self) -> Result<[u8; 32]> {
        Ok(Sha256::digest(self.to_cbor()?).into())
    }

    /// Authenticate against the independently trusted single owner. Check the
    /// header's certificate digest and the local device key before using it.
    ///
    /// # Errors
    /// Wrong lineage, owner, key or signature.
    pub fn verify(
        &self,
        scope: &Scope,
        owner: [u8; 16],
        owner_pk: &VerifyingKey,
    ) -> Result<CertifiedDevice> {
        if self.scope() != scope || self.claim.owner != owner || self.device_key() == owner_pk {
            return Err(Error::Signature);
        }
        wire::verify(
            owner_pk,
            SignerId::User(owner),
            Purpose::DeviceCert,
            &self.claim.body()?,
            &self.signature,
        )?;
        Ok(CertifiedDevice {
            cert: self.clone(),
            digest: self.packet_digest()?,
        })
    }

    #[must_use]
    pub fn scope(&self) -> &Scope {
        &self.claim.scope
    }

    #[must_use]
    pub fn owner(&self) -> [u8; 16] {
        self.claim.owner
    }

    #[must_use]
    pub fn device_id(&self) -> DeviceId {
        self.claim.device_id
    }

    #[must_use]
    pub fn device_key(&self) -> &VerifyingKey {
        &self.claim.device_key
    }

    #[must_use]
    pub fn created(&self) -> Timestamp {
        self.claim.created
    }

    #[must_use]
    pub fn label(&self) -> &DeviceLabel {
        &self.claim.label
    }

    #[must_use]
    pub fn endpoint(&self) -> Option<[u8; 32]> {
        self.claim.endpoint
    }
}

/// The exact owner-certified device and domain checked by [`DeviceCert::verify`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CertifiedDevice {
    cert: DeviceCert,
    pub(super) digest: [u8; 32],
}

impl Deref for CertifiedDevice {
    type Target = DeviceCert;

    fn deref(&self) -> &DeviceCert {
        &self.cert
    }
}

impl CertifiedDevice {
    pub(super) fn signer(&self) -> SignerId {
        SignerId::Device(*self.device_id().as_bytes())
    }

    pub(super) fn check_key(&self, scope: &Scope, signer: &SigningKey) -> Result<()> {
        if self.scope() != scope || self.device_key() != &signer.verifying_key() {
            return Err(Error::Signature);
        }
        Ok(())
    }
}
