//! Version 2 signatures. [RFC 10073 §6](https://www.rfc-editor.org/rfc/rfc10073#section-6)
//! `id-MLDSA65-Ed25519-SHA512` with mandatory ML-DSA-65 and Ed25519.
//!
//! The application context is `rs-pass/v2/sig/` followed by the purpose label.
//! The message is the typed signer ID (17 bytes), the versioned public key and
//! the canonical payload. Callers must authenticate the expected ID and key,
//! check protocol version and enforce canonical encoding and replay rules.
//! Never retry failed verification with the legacy API.
//!
//! ```
//! use rs_pass_crypto::{Purpose, signature_v2::{SignerId, SigningKey, Signature, VerifyingKey}};
//!
//! let device = SignerId::Device([7; 16]);
//! let key = SigningKey::generate(device)?;
//! let public = VerifyingKey::from_bytes(key.verifying_key().as_bytes())?;
//! let signed = key.sign(Purpose::Record, b"record")?;
//! let received = Signature::from_bytes(signed.as_bytes())?;
//! public.verify(device, Purpose::Record, b"record", &received)?;
//! # Ok::<(), rs_pass_crypto::Error>(())
//! ```

use std::sync::{Arc, OnceLock};

use curve25519_dalek::{edwards::CompressedEdwardsY, scalar::Scalar};
use ed25519_dalek::Signer;
use ml_dsa::MlDsa65;
use secrecy::ExposeSecret;
use sha2::{Digest, Sha512};
use zeroize::{ZeroizeOnDrop, Zeroizing};

use crate::{Aad, Error, Kek, Purpose, Result, SEAL_OVERHEAD, open, rng, seal};

/// Leading octet of encoded keys, signatures and wrapped keys.
pub const VERSION: u8 = 2;

const ML_PUBLIC_LEN: usize = 1952;
const ML_SIGNATURE_LEN: usize = 3309;
const SEEDS_LEN: usize = 64;
const PREFIX: &[u8] = b"CompositeAlgorithmSignatures2025";
const LABEL: &[u8] = b"COMPSIG-MLDSA65-Ed25519-SHA512";

/// Identity in the authenticated roster, certificate or snapshot share.
/// The role byte (user 1, device 2, share 3) precedes the 16 raw ID bytes
/// in both the signed message and the private key wrap's associated data.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum SignerId {
    User([u8; 16]),
    Device([u8; 16]),
    Share([u8; 16]),
}

impl SignerId {
    fn encoded(self) -> [u8; 17] {
        let (tag, id) = match self {
            Self::User(id) => (1, id),
            Self::Device(id) => (2, id),
            Self::Share(id) => (3, id),
        };
        let mut bytes = [tag; 17];
        let [_, tail @ ..] = &mut bytes;
        tail.copy_from_slice(&id);
        bytes
    }
}

/// Fresh, dedicated component keys. No transport seed or standalone signing API.
#[derive(ZeroizeOnDrop)]
pub struct SigningKey {
    ml: ml_dsa::SigningKey<MlDsa65>,
    ed: ed25519_dalek::SigningKey,
    #[zeroize(skip)]
    signer: SignerId,
    #[zeroize(skip)]
    public: VerifyingKey,
}

impl core::fmt::Debug for SigningKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("signature_v2::SigningKey(..)")
    }
}

impl SigningKey {
    /// `0x02 || seal(ML-DSA seed || Ed25519 seed)` with 32 bytes per seed.
    /// AAD is `rs-pass/v2/wrap/signing` followed by the typed signer ID.
    pub const WRAPPED_LEN: usize = 1 + SEAL_OVERHEAD + SEEDS_LEN;

    /// # Errors
    /// [`Error::Rng`] if either independent draw fails.
    pub fn generate(signer: SignerId) -> Result<Self> {
        let mut seeds = Zeroizing::new([0; SEEDS_LEN]);
        let (ml, ed) = seeds.split_at_mut(32);
        rng::fill(ml)?;
        rng::fill(ed)?;
        Self::from_seeds(signer, seeds.as_ref())
    }

    fn from_seeds(signer: SignerId, seeds: &[u8]) -> Result<Self> {
        let (ml, ed) = seeds.split_first_chunk::<32>().ok_or(Error::Format)?;
        let ml = ml_dsa::SigningKey::from_seed(ml.into());
        let ed = ed25519_dalek::SigningKey::from_bytes(ed.try_into().map_err(|_| Error::Format)?);
        let public = VerifyingKey::new(ml.as_ref().encode().as_slice(), ed.verifying_key());
        Ok(Self {
            ml,
            ed,
            signer,
            public,
        })
    }

    #[must_use]
    pub fn verifying_key(&self) -> VerifyingKey {
        self.public.clone()
    }

    /// Sign a canonical payload. ML-DSA uses fresh OS randomness on every call.
    /// Preserve the original signature when replaying the same stored object.
    ///
    /// # Errors
    /// [`Error::Sign`] on signing failure, including unavailable randomness.
    pub fn sign(&self, purpose: Purpose, canonical: &[u8]) -> Result<Signature> {
        let message = self.public.message(self.signer, purpose, canonical)?;
        let ml = self
            .ml
            .expanded_key()
            .sign_randomized(&message, LABEL, &mut getrandom::SysRng)
            .map_err(|_| Error::Sign)?;
        let ed = self.ed.try_sign(&message).map_err(|_| Error::Sign)?;
        let mut bytes = [VERSION; Signature::LEN];
        let [_, raw @ ..] = &mut bytes;
        let (first, last) = raw.split_at_mut(ML_SIGNATURE_LEN);
        first.copy_from_slice(&ml.encode());
        last.copy_from_slice(&ed.to_bytes());
        Ok(Signature(Arc::new(bytes)))
    }

    /// Seal both seeds under the KEK, bound to this signer and role.
    ///
    /// # Errors
    /// As [`crate::seal`].
    pub fn wrap(&self, kek: &Kek) -> Result<Vec<u8>> {
        let mut seeds = Zeroizing::new([0; SEEDS_LEN]);
        let (ml, ed) = seeds.split_at_mut(32);
        ml.copy_from_slice(self.ml.as_seed());
        ed.copy_from_slice(self.ed.as_bytes());
        let aad = Aad::signing_key_v2(&self.signer.encoded());
        let blob = seal(kek, seeds.as_ref(), &aad)?;
        Ok([&[VERSION][..], &blob].concat())
    }

    /// Open a v2 signing key for the expected signer.
    ///
    /// # Errors
    /// [`Error::Format`] on bad version or length, [`Error::Decrypt`] on
    /// wrong KEK, signer mismatch or tampering.
    pub fn unwrap(kek: &Kek, blob: &[u8], signer: SignerId) -> Result<Self> {
        let [VERSION, wrapped @ ..] = blob else {
            return Err(Error::Format);
        };
        if blob.len() != Self::WRAPPED_LEN {
            return Err(Error::Format);
        }
        let plain = open(kek, wrapped, &Aad::signing_key_v2(&signer.encoded()))?;
        Self::from_seeds(signer, plain.expose_secret())
    }
}

/// A shared handle to a single key. Keep one per signer across repeated checks.
#[derive(Clone)]
pub struct VerifyingKey(Arc<Public>);

struct Public {
    bytes: [u8; VerifyingKey::LEN],
    ed: ed25519_dalek::VerifyingKey,
    // Expanding every untrusted member key eagerly costs tens of KiB per entry.
    ml: OnceLock<ml_dsa::VerifyingKey<MlDsa65>>,
}

impl core::fmt::Debug for VerifyingKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("signature_v2::VerifyingKey(..)")
    }
}

impl PartialEq for VerifyingKey {
    fn eq(&self, other: &Self) -> bool {
        self.as_bytes() == other.as_bytes()
    }
}

impl Eq for VerifyingKey {}

impl VerifyingKey {
    /// `0x02 || ML-DSA-65 public key (1952 bytes) || Ed25519 public key (32 bytes)`.
    pub const LEN: usize = 1 + ML_PUBLIC_LEN + ed25519_dalek::PUBLIC_KEY_LENGTH;

    fn new(ml: &[u8], ed: ed25519_dalek::VerifyingKey) -> Self {
        let mut bytes = [VERSION; Self::LEN];
        let [_, raw @ ..] = &mut bytes;
        let (first, last) = raw.split_at_mut(ML_PUBLIC_LEN);
        first.copy_from_slice(ml);
        last.copy_from_slice(ed.as_bytes());
        Self(Arc::new(Public {
            bytes,
            ed,
            ml: OnceLock::new(),
        }))
    }

    /// # Errors
    /// [`Error::Format`] on wrong length or version, [`Error::PublicKey`]
    /// on a zero ML-DSA field or an invalid Ed25519 public key.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        let [VERSION, raw @ ..] = bytes else {
            return Err(Error::Format);
        };
        if bytes.len() != Self::LEN {
            return Err(Error::Format);
        }
        let (ml, ed) = raw.split_at(ML_PUBLIC_LEN);
        if ml.iter().all(|&b| b == 0) {
            return Err(Error::PublicKey);
        }
        let point = CompressedEdwardsY(ed.try_into().map_err(|_| Error::PublicKey)?)
            .decompress_nist_full()
            .ok_or(Error::PublicKey)?;
        Ok(Self::new(ml, point.into()))
    }

    #[must_use]
    pub fn as_bytes(&self) -> &[u8; Self::LEN] {
        &self.0.bytes
    }

    fn message(
        &self,
        signer: SignerId,
        purpose: Purpose,
        canonical: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>> {
        let ctx = [b"rs-pass/v2/sig/".as_slice(), purpose.label()].concat();
        representative(&ctx, &[&signer.encoded(), self.as_bytes(), canonical])
    }

    /// Verify both signatures against the expected identity and canonical payload.
    ///
    /// # Errors
    /// [`Error::Signature`] if either component fails.
    pub fn verify(
        &self,
        signer: SignerId,
        purpose: Purpose,
        canonical: &[u8],
        signature: &Signature,
    ) -> Result<()> {
        let message = self.message(signer, purpose, canonical)?;
        self.verify_representative(&message, signature)
    }

    fn verify_representative(&self, message: &[u8], signature: &Signature) -> Result<()> {
        let [_, raw @ ..] = signature.as_bytes();
        let (ml, ed) = raw.split_at(ML_SIGNATURE_LEN);
        let ed = ed25519_dalek::Signature::from_slice(ed).map_err(|_| Error::Signature)?;
        self.0
            .ed
            .verify_strict(message, &ed)
            .map_err(|_| Error::Signature)?;

        let [_, public @ ..] = self.as_bytes();
        let (key, _) = public.split_at(ML_PUBLIC_LEN);
        let encoded = key.try_into().map_err(|_| Error::PublicKey)?;
        let key = self
            .0
            .ml
            .get_or_init(|| ml_dsa::VerifyingKey::decode(encoded));
        let ml = ml_dsa::Signature::try_from(ml).map_err(|_| Error::Signature)?;
        key.verify_with_context(message, LABEL, &ml)
            .then_some(())
            .ok_or(Error::Signature)
    }
}

// RFC 10073 §§3.2–3.3. Stream the fixed fields and payload into PH without
// copying the record. Only LABEL goes to the inner FIPS 204 context.
fn representative(ctx: &[u8], parts: &[&[u8]]) -> Result<Zeroizing<Vec<u8>>> {
    let len = u8::try_from(ctx.len()).map_err(|_| Error::Format)?;
    let mut hash = Sha512::new();
    for part in parts {
        hash.update(part);
    }
    let digest = Zeroizing::new(hash.finalize());
    Ok(Zeroizing::new(
        [PREFIX, LABEL, &[len], ctx, &digest].concat(),
    ))
}

/// Compact, shared wire bytes. Parsing alone does not authenticate the payload.
#[derive(Clone, PartialEq, Eq)]
pub struct Signature(Arc<[u8; Self::LEN]>);

impl core::fmt::Debug for Signature {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("signature_v2::Signature(..)")
    }
}

impl Signature {
    /// `0x02 || ML-DSA-65 signature (3309 bytes) || Ed25519 signature (64 bytes)`.
    pub const LEN: usize = 1 + ML_SIGNATURE_LEN + ed25519_dalek::SIGNATURE_LENGTH;

    /// # Errors
    /// [`Error::Format`] on wrong length or version, [`Error::Signature`]
    /// on malformed ML-DSA or noncanonical or small-order Ed25519 data.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        let encoded: &[u8; Self::LEN] = bytes.try_into().map_err(|_| Error::Format)?;
        let [VERSION, raw @ ..] = encoded else {
            return Err(Error::Format);
        };
        let (ml, ed) = raw.split_at(ML_SIGNATURE_LEN);
        let ed = ed25519_dalek::Signature::from_slice(ed).map_err(|_| Error::Signature)?;
        let r = CompressedEdwardsY(*ed.r_bytes())
            .decompress_rfc8032()
            .ok_or(Error::Signature)?;
        if r.is_small_order() || !bool::from(Scalar::from_canonical_bytes(*ed.s_bytes()).is_some())
        {
            return Err(Error::Signature);
        }
        ml_dsa::Signature::<MlDsa65>::try_from(ml).map_err(|_| Error::Signature)?;
        Ok(Self(Arc::new(*encoded)))
    }

    #[must_use]
    pub fn as_bytes(&self) -> &[u8; Self::LEN] {
        &self.0
    }
}

#[cfg(test)]
mod tests;
