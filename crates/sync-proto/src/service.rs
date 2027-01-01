//! Shared service-account token format and proof-key validation.

use base32ct::{Base32Unpadded, Encoding as _};
use minicbor::{CborLen, Decode, Encode};
use rs_pass_crypto::{SigningKey, UserKeyset};
use rs_pass_model::{DeviceId, VaultId};
use zeroize::Zeroizing;

use crate::{DeviceCert, Error, Result};

pub const PREFIX: &str = "rsst1-";

/// Wire representation of the rsst1 service-account token.
#[derive(Encode, Decode, CborLen)]
#[cbor(map)]
pub struct TokenWire {
    #[n(0)]
    #[cbor(with = "minicbor::bytes")]
    pub user_id: [u8; 16],
    #[n(1)]
    #[cbor(with = "minicbor::bytes")]
    pub seeds: [u8; 64],
    #[n(2)]
    pub device_id: DeviceId,
    #[n(3)]
    #[cbor(with = "minicbor::bytes")]
    pub device_seed: [u8; 32],
    #[n(4)]
    pub server: String,
    #[n(5)]
    pub vaults: Vec<VaultId>,
    #[n(6)]
    #[cbor(with = "minicbor::bytes")]
    pub cert: Vec<u8>,
    /// Trust anchor (creator's genesis key) per vault, pinned by the owner: a server cannot
    /// substitute another vault's membership.
    #[n(7)]
    #[cbor(default)]
    pub anchors: Vec<Anchor>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Encode, Decode, minicbor::CborLen)]
#[cbor(map)]
pub struct Anchor {
    #[n(0)]
    pub vault: VaultId,
    #[n(1)]
    #[cbor(with = "minicbor::bytes")]
    pub key: [u8; 32],
}

impl Drop for TokenWire {
    fn drop(&mut self) {
        zeroize::Zeroize::zeroize(&mut self.seeds);
        zeroize::Zeroize::zeroize(&mut self.device_seed);
    }
}

impl core::fmt::Debug for TokenWire {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("TokenWire").finish_non_exhaustive()
    }
}

impl TokenWire {
    /// Parse the token and check its device certificate against both key pairs.
    ///
    /// # Errors
    /// Malformed token or a device certificate inconsistent with the supplied keys.
    pub fn parse(text: &str) -> Result<(Self, UserKeyset, SigningKey)> {
        let text = Zeroizing::new(text.trim().to_ascii_lowercase());
        let body = text.strip_prefix(PREFIX).ok_or(Error::Signature)?;
        let bytes = Zeroizing::new(Base32Unpadded::decode_vec(body).map_err(|_| Error::Signature)?);
        let wire: Self = minicbor::decode(&bytes).map_err(|_| Error::Signature)?;
        let keyset = UserKeyset::from_seeds(&Zeroizing::new(wire.seeds))?;
        let device_key = SigningKey::from_transport_seed(&Zeroizing::new(wire.device_seed));
        let cert = DeviceCert::from_cbor(&wire.cert)?;
        cert.verify(&keyset.signing_key().verifying_key())?;
        if cert.device_key != device_key.verifying_key()
            || cert.device_id != wire.device_id
            || cert.user_id != Some(wire.user_id)
        {
            return Err(Error::Signature);
        }
        Ok((wire, keyset, device_key))
    }
}
