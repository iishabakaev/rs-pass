//! Key hierarchy and primitives. Spec: `docs/tech/crypto.md`.
#![forbid(unsafe_code)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

// `test-util` makes `KdfParams::known` accept the insecure Argon2 set (header downgrade).
// cargo-fuzz builds optimized without debug assertions, hence `fuzzing`.
#[cfg(all(feature = "test-util", not(debug_assertions), not(fuzzing)))]
compile_error!("feature `test-util` accepts insecure KDF params; debug and fuzz builds only");

mod aead;
mod kdf;
mod key;
mod locked;
mod pair;
#[cfg(feature = "pake")]
mod pake;
mod rng;
mod secret_key;
mod share;
mod sign;
pub mod signature_v2;

pub use aead::{Aad, Revision, SEAL_OVERHEAD, open, seal, unwrap_key, wrap_key};
pub use kdf::{
    KdfParams, Salt, derive_export_key, derive_hardware_wrap_key, derive_kek,
    open_yubikey_secret_key, seal_yubikey_secret_key, share_link_keys,
};
pub use key::{
    DataKey, ExportKey, HardwareWrapKey, IndexKey, ItemKey, Kek, LocalKey, SymmetricKey, VaultKey,
};
pub use locked::{SuggestKey, open_locked_index, seal_locked_index};
pub use pair::{Pairing, PairingSecret};
#[cfg(feature = "pake")]
pub use pake::{PakeAttempt, PakeClient, PakeRegistration};
pub use secret_key::SecretKey;
pub use share::{
    RecipientPublic, RecipientSecret, UserKeyset, UserPublicKey, open_activity_key, open_data_key,
    open_emergency_key, open_vault_key, seal_activity_key, seal_data_key, seal_emergency_key,
    seal_vault_key,
};
pub use sign::{Purpose, Signature, SigningKey, VerifyingKey, verify_batch};

/// Crate error. Never carries secret material; decryption failures are not
/// distinguished (wrong key, tampering and bad commitment look the same).
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error {
    #[error("decryption failed")]
    Decrypt,
    #[error("malformed ciphertext")]
    Format,
    #[error("invalid Secret Key")]
    SecretKeyFormat,
    #[error("invalid public key")]
    PublicKey,
    #[error("invalid signature")]
    Signature,
    #[error("OS random generator failed")]
    Rng,
    #[error("key derivation failed")]
    Kdf,
    #[error("encryption failed")]
    Encrypt,
    #[error("signature generation failed")]
    Sign,
}

pub type Result<T, E = Error> = core::result::Result<T, E>;
