use secrecy::{ExposeSecret, SecretBox};
use zeroize::Zeroizing;

use crate::{Result, rng};

pub(crate) const KEY_LEN: usize = 32;

/// 256-bit symmetric key. Sealed: only the key types of this crate implement it.
pub trait SymmetricKey: sealed::Raw + Sized {
    /// Fresh random key.
    ///
    /// # Errors
    /// [`crate::Error::Rng`] if the OS generator fails.
    fn generate() -> Result<Self> {
        let mut bytes = Box::new([0u8; KEY_LEN]);
        rng::fill(bytes.as_mut())?;
        Ok(Self::from_raw(SecretBox::new(bytes)))
    }
}

pub(crate) mod sealed {
    use secrecy::SecretBox;

    pub trait Raw {
        fn raw(&self) -> &SecretBox<[u8; super::KEY_LEN]>;
        fn from_raw(bytes: SecretBox<[u8; super::KEY_LEN]>) -> Self;
    }
}

macro_rules! symmetric_key {
    ($(#[$doc:meta])* $name:ident) => {
        $(#[$doc])*
        #[derive(Debug)]
        pub struct $name(SecretBox<[u8; KEY_LEN]>);

        impl sealed::Raw for $name {
            fn raw(&self) -> &SecretBox<[u8; KEY_LEN]> {
                &self.0
            }
            fn from_raw(bytes: SecretBox<[u8; KEY_LEN]>) -> Self {
                Self(bytes)
            }
        }

        impl SymmetricKey for $name {}
    };
}

symmetric_key!(
    /// Key-encryption key from password + Secret Key. Never leaves the device.
    Kek
);
symmetric_key!(
    /// Per-vault key; wraps item keys and the index key.
    VaultKey
);
symmetric_key!(
    /// Per-item key; encrypts the secret tier.
    ItemKey
);
symmetric_key!(
    /// Per-vault key for the index tier of all items.
    IndexKey
);
symmetric_key!(
    /// Key of one encrypted export file, from the export password alone.
    ExportKey
);
symmetric_key!(
    /// Per-file key of a dev-secret file (`crypto.md` § Dev secret files).
    DataKey
);

symmetric_key!(
    /// Device-local blob store of one vault file (`crypto.md` § Key wrap); never synced.
    LocalKey
);

impl LocalKey {
    /// Row id for blob `name`: HKDF-SHA256 keyed by this key, so names never reach disk.
    ///
    /// # Errors
    /// [`crate::Error::Kdf`] only on an HKDF length bug.
    pub fn name_id(&self, name: &[u8]) -> crate::Result<[u8; 32]> {
        let mut out = [0u8; 32];
        hkdf::Hkdf::<sha2::Sha256>::new(None, expose(self))
            .expand_multi_info(&[b"rs-pass/v1/local/id", name], &mut out)
            .map_err(|_| crate::Error::Kdf)?;
        Ok(out)
    }
}

symmetric_key!(
    /// Seals the package of a P2P pairing (`crypto.md` § P2P pairing).
    PairingKey
);

symmetric_key!(
    /// Wraps the KEK for biometric unlock; derived from a secret only OS hardware reproduces
    /// (`crypto.md` § Biometric unlock). Never stored.
    HardwareWrapKey
);

impl Kek {
    /// Raw bytes, only for an OS hardware-bound key store (`crypto.md` § Biometric unlock).
    /// Never store, log or send them in clear.
    #[must_use]
    pub fn to_bytes(&self) -> Zeroizing<[u8; KEY_LEN]> {
        let mut out = Zeroizing::new([0u8; KEY_LEN]);
        out.copy_from_slice(self.0.expose_secret());
        out
    }

    /// Inverse of [`Self::to_bytes`].
    #[must_use]
    pub fn from_bytes(bytes: &Zeroizing<[u8; KEY_LEN]>) -> Self {
        Self(SecretBox::init_with_mut(|k: &mut [u8; KEY_LEN]| {
            k.copy_from_slice(bytes.as_slice());
        }))
    }
}

pub(crate) fn expose<K: sealed::Raw>(key: &K) -> &[u8; KEY_LEN] {
    key.raw().expose_secret()
}
