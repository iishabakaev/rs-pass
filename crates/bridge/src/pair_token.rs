//! Per-installation pairing token (`docs/tech/browser-extension.md` § Pairing): issued to the
//! one extension whose request the user approved, sent with every later request. The desktop
//! stores only its hash, so a paired origin alone (shared by every Chromium browser and
//! profile with the extension) is not enough.

use base64ct::{Base64UrlUnpadded, Encoding};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::{Error, Result};

/// Bearer secret of one paired extension installation. `Debug` never shows it.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct PairToken(Zeroizing<String>);

impl PairToken {
    /// 32 random bytes, base64url.
    ///
    /// # Errors
    /// [`Error::Rng`].
    pub fn generate() -> Result<Self> {
        let mut bytes = Zeroizing::new([0u8; 32]);
        getrandom::fill(bytes.as_mut()).map_err(|_| Error::Rng)?;
        Ok(Self(Zeroizing::new(Base64UrlUnpadded::encode_string(
            bytes.as_ref(),
        ))))
    }

    /// What the desktop stores: SHA-256, base64url. Not secret on its own.
    #[must_use]
    pub fn hash(&self) -> String {
        Base64UrlUnpadded::encode_string(&Sha256::digest(self.0.as_bytes()))
    }
}

impl std::fmt::Debug for PairToken {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("PairToken(..)")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tokens_are_unique_and_hash_stably() {
        let (a, b) = (
            PairToken::generate().unwrap(),
            PairToken::generate().unwrap(),
        );
        assert_ne!(a, b);
        assert_eq!(a.hash(), a.clone().hash());
        assert_ne!(a.hash(), b.hash());
        assert_eq!(format!("{a:?}"), "PairToken(..)");
    }
}
