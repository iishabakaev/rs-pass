//! P2P pairing keys from the secret in a pairing offer (`docs/tech/crypto.md` § P2P pairing).

use hkdf::Hkdf;
use secrecy::{ExposeSecret, SecretBox, SecretSlice};
use sha2::Sha256;
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use crate::key::{PairingKey, sealed::Raw};
use crate::{Aad, Error, Result, open, rng, seal};

const INFO: &[u8] = b"rs-pass/v1/pair";
const SECRET_LEN: usize = 32;

/// One-time secret of a pairing offer. Zeroized on drop; never printed.
pub struct PairingSecret(SecretBox<[u8; SECRET_LEN]>);

impl core::fmt::Debug for PairingSecret {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("PairingSecret(..)")
    }
}

impl PairingSecret {
    /// # Errors
    /// [`Error::Rng`] if the OS generator fails.
    pub fn generate() -> Result<Self> {
        Ok(Self(SecretBox::new(Box::new(rng::array::<SECRET_LEN>()?))))
    }

    #[must_use]
    pub fn from_bytes(bytes: &[u8; SECRET_LEN]) -> Self {
        Self(SecretBox::new(Box::new(*bytes)))
    }

    /// For the offer text only.
    #[must_use]
    pub fn to_bytes(&self) -> Zeroizing<[u8; SECRET_LEN]> {
        Zeroizing::new(*self.0.expose_secret())
    }
}

/// Keys of one pairing between two endpoint ids. `Debug` prints none of them.
pub struct Pairing {
    seal: PairingKey,
    proof: Zeroizing<[u8; 32]>,
    code: u32,
}

impl core::fmt::Debug for Pairing {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("Pairing(..)")
    }
}

impl Pairing {
    /// `HKDF-SHA256(secret, salt = offerer || joiner, "rs-pass/v1/pair")`: seal key, proof,
    /// confirmation code.
    ///
    /// # Errors
    /// [`Error::Kdf`] only on an HKDF length bug.
    pub fn derive(secret: &PairingSecret, offerer: &[u8; 32], joiner: &[u8; 32]) -> Result<Self> {
        let salt = [offerer.as_slice(), joiner].concat();
        let mut okm = Zeroizing::new([0u8; 68]);
        Hkdf::<Sha256>::new(Some(&salt), secret.0.expose_secret())
            .expand(INFO, okm.as_mut())
            .map_err(|_| Error::Kdf)?;
        let (key, rest) = okm.split_first_chunk::<32>().ok_or(Error::Kdf)?;
        let (proof, code) = rest.split_first_chunk::<32>().ok_or(Error::Kdf)?;
        let code: [u8; 4] = code.try_into().map_err(|_| Error::Kdf)?;
        Ok(Self {
            seal: PairingKey::from_raw(SecretBox::new(Box::new(*key))),
            proof: Zeroizing::new(*proof),
            code: u32::from_be_bytes(code) % 1_000_000,
        })
    }

    /// What the joiner sends to show it knows the secret.
    #[must_use]
    pub fn proof(&self) -> [u8; 32] {
        *self.proof
    }

    /// Constant-time check of the joiner's proof.
    #[must_use]
    pub fn check_proof(&self, proof: &[u8]) -> bool {
        proof.len() == 32 && bool::from(self.proof.as_slice().ct_eq(proof))
    }

    /// Six digits both screens show; differ for any other joiner endpoint.
    #[must_use]
    pub fn code(&self) -> String {
        format!("{:06}", self.code)
    }

    /// # Errors
    /// As [`crate::seal`].
    pub fn seal(&self, plaintext: &[u8]) -> Result<Vec<u8>> {
        seal(&self.seal, plaintext, &Aad::pairing_package())
    }

    /// # Errors
    /// [`Error::Decrypt`] on another secret or tampering.
    pub fn open(&self, blob: &[u8]) -> Result<SecretSlice<u8>> {
        open(&self.seal, blob, &Aad::pairing_package())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn both_sides_agree_and_others_differ() -> Result<()> {
        let secret = PairingSecret::generate()?;
        let (offerer, joiner) = ([1; 32], [2; 32]);
        let a = Pairing::derive(&secret, &offerer, &joiner)?;
        let b = Pairing::derive(
            &PairingSecret::from_bytes(&secret.to_bytes()),
            &offerer,
            &joiner,
        )?;
        assert!(a.check_proof(&b.proof()));
        assert_eq!(a.code(), b.code());
        let blob = a.seal(b"package")?;
        assert_eq!(b.open(&blob)?.expose_secret(), b"package");
        let other = Pairing::derive(&secret, &offerer, &[3; 32])?;
        assert!(!a.check_proof(&other.proof()));
        assert!(other.open(&blob).is_err());
        let wrong = Pairing::derive(&PairingSecret::generate()?, &offerer, &joiner)?;
        assert!(wrong.open(&blob).is_err() && !a.check_proof(&wrong.proof()));
        assert_eq!(a.code().len(), 6);
        Ok(())
    }

    #[test]
    fn debug_prints_no_key_material() -> Result<()> {
        let secret = PairingSecret::generate()?;
        let pairing = Pairing::derive(&secret, &[1; 32], &[2; 32])?;
        assert_eq!(format!("{pairing:?}"), "Pairing(..)");
        assert_eq!(format!("{secret:?}"), "PairingSecret(..)");
        Ok(())
    }
}
