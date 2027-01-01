//! Ed25519 with purpose-labelled messages, `docs/tech/crypto.md` § Signatures.

use ed25519_dalek::Signer;
use secrecy::ExposeSecret;

use crate::{Aad, Error, Kek, Result, open, rng, seal};

/// What a signature authorizes; part of the signed bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Purpose {
    Record,
    DeviceCert,
    Challenge,
    /// Frame of a device's sync log (`docs/tech/sync.md` § Folder transport).
    LogFrame,
    /// Independently signed human activity history.
    HumanActivity,
    /// A device has durably applied an exact sync checkpoint.
    CheckpointAck,
    /// Surrender of one item's HOTP authority to another device.
    HotpTransfer,
    /// `vault.join` of a shared folder, by the user signing key.
    JoinFile,
    /// Device revocation, by the user signing key.
    DeviceRevoke,
    /// An owner-approved change submitted through the server admin panel.
    AdminChange,
    /// Membership log entry of a vault, by a member's user signing key.
    Membership,
    /// New user key accepting a succession (rekey), `docs/tech/sharing.md` § Rekey.
    Succession,
    /// Delivery of a server snapshot share.
    ShareDelivery,
    /// An owner publishes a vault recovery capsule.
    EmergencyEscrow,
    /// The owner authenticates the local v2 vault header.
    VaultHeader,
}

impl Purpose {
    pub(crate) const fn label(self) -> &'static [u8] {
        match self {
            Self::Record => b"record",
            Self::DeviceCert => b"device-cert",
            Self::Challenge => b"challenge",
            Self::LogFrame => b"log-frame",
            Self::HumanActivity => b"human-activity",
            Self::CheckpointAck => b"checkpoint-ack",
            Self::HotpTransfer => b"hotp-transfer",
            Self::JoinFile => b"join-file",
            Self::DeviceRevoke => b"device-revoke",
            Self::AdminChange => b"admin-change",
            Self::Membership => b"membership",
            Self::Succession => b"succession",
            Self::ShareDelivery => b"share-delivery",
            Self::EmergencyEscrow => b"emergency-escrow",
            Self::VaultHeader => b"vault-header",
        }
    }
}

fn labelled(purpose: Purpose, message: &[u8]) -> Vec<u8> {
    [b"rs-pass/v1/sig/", purpose.label(), b"\0", message].concat()
}

/// Ed25519 private key (device key, user signing key). Zeroized on drop.
pub struct SigningKey(ed25519_dalek::SigningKey);

impl core::fmt::Debug for SigningKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_tuple("SigningKey")
            .field(&self.verifying_key())
            .finish()
    }
}

impl SigningKey {
    /// # Errors
    /// [`Error::Rng`] if the OS generator fails.
    pub fn generate() -> Result<Self> {
        let seed = zeroize::Zeroizing::new(rng::array::<32>()?);
        Ok(Self::from_seed(&seed))
    }

    pub(crate) fn from_seed(seed: &[u8; 32]) -> Self {
        Self(ed25519_dalek::SigningKey::from_bytes(seed))
    }

    pub(crate) fn seed(&self) -> zeroize::Zeroizing<[u8; 32]> {
        zeroize::Zeroizing::new(self.0.to_bytes())
    }

    /// Seed as the iroh endpoint secret: the device key is also its P2P identity
    /// (`crypto.md` § P2P pairing). Never store or log it.
    #[must_use]
    pub fn transport_seed(&self) -> zeroize::Zeroizing<[u8; 32]> {
        self.seed()
    }

    /// Key from a seed exported with [`Self::transport_seed`] (service account tokens).
    #[must_use]
    pub fn from_transport_seed(seed: &zeroize::Zeroizing<[u8; 32]>) -> Self {
        Self::from_seed(seed)
    }

    /// Second handle on the same key (e.g. for network work outside a lock); both zeroize
    /// on drop.
    #[must_use]
    pub fn duplicate(&self) -> Self {
        Self::from_seed(&self.seed())
    }

    #[must_use]
    pub fn verifying_key(&self) -> VerifyingKey {
        VerifyingKey(self.0.verifying_key())
    }

    #[must_use]
    pub fn sign(&self, purpose: Purpose, message: &[u8]) -> Signature {
        Signature(self.0.sign(&labelled(purpose, message)))
    }

    /// Seal the device key under the KEK for local storage (never synced).
    ///
    /// # Errors
    /// As [`crate::seal`].
    pub fn wrap(&self, kek: &Kek, device_id: &[u8; 16]) -> Result<Vec<u8>> {
        seal(kek, self.seed().as_ref(), &Aad::device_key(device_id))
    }

    /// # Errors
    /// [`Error::Decrypt`] on wrong KEK or tampering, [`Error::Format`] on bad length.
    pub fn unwrap(kek: &Kek, blob: &[u8], device_id: &[u8; 16]) -> Result<Self> {
        let plain = open(kek, blob, &Aad::device_key(device_id))?;
        let seed: zeroize::Zeroizing<[u8; 32]> = zeroize::Zeroizing::new(
            plain
                .expose_secret()
                .try_into()
                .map_err(|_| Error::Format)?,
        );
        Ok(Self::from_seed(&seed))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VerifyingKey(ed25519_dalek::VerifyingKey);

impl VerifyingKey {
    /// # Errors
    /// [`Error::PublicKey`] if the bytes are not a valid Ed25519 point.
    pub fn from_bytes(bytes: &[u8; 32]) -> Result<Self> {
        ed25519_dalek::VerifyingKey::from_bytes(bytes)
            .map(Self)
            .map_err(|_| Error::PublicKey)
    }

    #[must_use]
    pub fn to_bytes(&self) -> [u8; 32] {
        self.0.to_bytes()
    }

    /// Strict verification (rejects malleable and small-order signatures).
    ///
    /// # Errors
    /// [`Error::Signature`] if the signature does not match.
    pub fn verify(&self, purpose: Purpose, message: &[u8], signature: &Signature) -> Result<()> {
        self.0
            .verify_strict(&labelled(purpose, message), &signature.0)
            .map_err(|_| Error::Signature)
    }
}

/// Check many signatures at once (`crypto.md` § Signatures): about twice as fast as one by one
/// for large sets. Only for signatures that already passed [`VerifyingKey::verify`] when
/// they arrived; it re-checks stored ones (vault open), where it rejects any change.
///
/// # Errors
/// [`Error::Signature`] if any signature does not match (which one is not said: check
/// one by one to find it).
pub fn verify_batch(items: &[(VerifyingKey, Purpose, &[u8], Signature)]) -> Result<()> {
    if items.is_empty() {
        return Ok(());
    }
    let messages: Vec<Vec<u8>> = items
        .iter()
        .map(|(_, purpose, message, _)| labelled(*purpose, message))
        .collect();
    let messages: Vec<&[u8]> = messages.iter().map(Vec::as_slice).collect();
    let signatures: Vec<ed25519_dalek::Signature> = items.iter().map(|i| i.3.0).collect();
    let keys: Vec<ed25519_dalek::VerifyingKey> = items.iter().map(|i| i.0.0).collect();
    if keys.iter().any(ed25519_dalek::VerifyingKey::is_weak) {
        return Err(Error::Signature);
    }
    ed25519_dalek::verify_batch(&messages, &signatures, &keys).map_err(|_| Error::Signature)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Signature(ed25519_dalek::Signature);

impl Signature {
    #[must_use]
    pub fn from_bytes(bytes: &[u8; 64]) -> Self {
        Self(ed25519_dalek::Signature::from_bytes(bytes))
    }

    #[must_use]
    pub fn to_bytes(&self) -> [u8; 64] {
        self.0.to_bytes()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn signature_verifies_for_same_purpose_only() -> Result<()> {
        let key = SigningKey::generate()?;
        let sig = key.sign(Purpose::Record, b"m");
        key.verifying_key().verify(Purpose::Record, b"m", &sig)?;
        assert!(
            key.verifying_key()
                .verify(Purpose::Challenge, b"m", &sig)
                .is_err()
        );
        assert!(
            key.verifying_key()
                .verify(Purpose::Record, b"n", &sig)
                .is_err()
        );
        Ok(())
    }

    #[test]
    fn wrapped_device_key_opens_only_for_its_device() -> Result<()> {
        let kek = <Kek as crate::SymmetricKey>::generate()?;
        let key = SigningKey::generate()?;
        let blob = key.wrap(&kek, &[1; 16])?;
        let back = SigningKey::unwrap(&kek, &blob, &[1; 16])?;
        assert_eq!(back.verifying_key(), key.verifying_key());
        assert!(SigningKey::unwrap(&kek, &blob, &[2; 16]).is_err());
        Ok(())
    }

    #[test]
    fn batch_rejects_any_changed_signature_or_purpose() -> Result<()> {
        let keys: Vec<SigningKey> = (0..5)
            .map(|_| SigningKey::generate())
            .collect::<Result<_>>()?;
        let messages: Vec<Vec<u8>> = (0..5u8).map(|i| vec![i; 40]).collect();
        let mut items: Vec<_> = keys
            .iter()
            .zip(&messages)
            .map(|(k, m)| {
                (
                    k.verifying_key(),
                    Purpose::Record,
                    m.as_slice(),
                    k.sign(Purpose::Record, m),
                )
            })
            .collect();
        verify_batch(&items)?;
        verify_batch(&[])?;
        let mut wrong_purpose = items.clone();
        if let Some(item) = wrong_purpose.get_mut(2) {
            item.1 = Purpose::Challenge;
        }
        assert!(verify_batch(&wrong_purpose).is_err());
        let other = keys.first().map(|k| k.sign(Purpose::Record, b"other"));
        if let (Some(item), Some(sig)) = (items.get_mut(4), other) {
            item.3 = sig;
        }
        assert!(verify_batch(&items).is_err());
        Ok(())
    }
}
