//! Committing AEAD (`UtC` over XChaCha20-Poly1305), `docs/tech/crypto.md` § Committing AEAD.

use chacha20poly1305::aead::inout::InOutBuf;
use chacha20poly1305::aead::{AeadInOut, KeyInit, Tag};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use hkdf::Hkdf;
use secrecy::{ExposeSecret, ExposeSecretMut, SecretBox, SecretSlice};
use sha2::Sha256;
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use crate::key::{KEY_LEN, SymmetricKey, expose};
use crate::{Error, Result, rng};

const VERSION: u8 = 0x01;
const NONCE_LEN: usize = 24;
const COMMIT_LEN: usize = 32;
const TAG_LEN: usize = 16;
const HEADER_LEN: usize = 1 + NONCE_LEN + COMMIT_LEN;
/// Size added by the committing AEAD header and authentication tag.
pub const SEAL_OVERHEAD: usize = HEADER_LEN + TAG_LEN;
const INFO: &[u8] = b"rs-pass/v1/aead";

/// Which revision of an item a record is: its hybrid logical clock and authoring device.
/// Bound into the item AADs, so a ciphertext only opens in the record it was sealed for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Revision {
    pub wall_ms: u64,
    pub counter: u32,
    pub device: [u8; 16],
}

/// Caller context bound into a ciphertext. Constructors follow the AAD table in `crypto.md`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Aad(Vec<u8>);

impl Aad {
    fn labeled(label: &[u8], ids: &[&[u8; 16]]) -> Self {
        let mut out = Vec::with_capacity(label.len() + 16 * ids.len());
        out.extend_from_slice(label);
        for id in ids {
            out.extend_from_slice(*id);
        }
        Self(out)
    }

    #[must_use]
    pub fn shared_snapshot(id: &[u8; 16]) -> Self {
        Self::labeled(b"rs-pass/v1/shared-snapshot", &[id])
    }

    #[must_use]
    pub fn keyset(user_id: &[u8; 16]) -> Self {
        Self::labeled(b"rs-pass/v1/wrap/keyset", &[user_id])
    }

    /// Shared activity ciphertext belongs to one vault and reporting device.
    #[must_use]
    pub fn human_activity(vault_id: &[u8; 16], device_id: &[u8; 16]) -> Self {
        Self::labeled(b"rs-pass/v1/human-activity", &[vault_id, device_id])
    }

    /// Device-local blob key, wrapped under the KEK.
    #[must_use]
    pub fn local_key(vault_id: &[u8; 16]) -> Self {
        Self::labeled(b"rs-pass/v1/wrap/local", &[vault_id])
    }

    /// One device-local blob: vault and keyed row id.
    #[must_use]
    pub fn local_value(vault_id: &[u8; 16], id: &[u8; 32]) -> Self {
        let mut aad = Self::labeled(b"rs-pass/v1/local/value", &[vault_id]);
        aad.0.extend_from_slice(id);
        aad
    }

    /// P2P pairing package (`crypto.md` § P2P pairing).
    #[must_use]
    pub fn pairing_package() -> Self {
        Self::labeled(b"rs-pass/v1/pair/package", &[])
    }

    #[must_use]
    pub fn device_key(device_id: &[u8; 16]) -> Self {
        Self::labeled(b"rs-pass/v1/wrap/device", &[device_id])
    }

    pub(crate) fn signing_key_v2(signer: &[u8; 17]) -> Self {
        Self([b"rs-pass/v2/wrap/signing".as_slice(), signer].concat())
    }

    pub(crate) fn recipient_v2(user_id: &[u8; 16]) -> Self {
        Self::labeled(b"rs-pass/v2/wrap/recipient", &[user_id])
    }

    #[must_use]
    pub fn index_key(vault_id: &[u8; 16]) -> Self {
        Self::labeled(b"rs-pass/v1/wrap/index", &[vault_id])
    }

    /// Item key of one revision.
    #[must_use]
    pub fn item_key(vault_id: &[u8; 16], item_id: &[u8; 16], revision: &Revision) -> Self {
        Self::labeled(b"rs-pass/v1/wrap/item", &[vault_id, item_id]).with(revision)
    }

    /// Index tier of one revision.
    #[must_use]
    pub fn item_index(vault_id: &[u8; 16], item_id: &[u8; 16], revision: &Revision) -> Self {
        Self::labeled(b"rs-pass/v1/item/index", &[vault_id, item_id]).with(revision)
    }

    /// Secret tier of one revision.
    #[must_use]
    pub fn item_secret(vault_id: &[u8; 16], item_id: &[u8; 16], revision: &Revision) -> Self {
        Self::labeled(b"rs-pass/v1/item/secret", &[vault_id, item_id]).with(revision)
    }

    /// One 128 KiB chunk of the secret tier, bound to position and complete plaintext length.
    #[must_use]
    pub fn item_chunk(
        vault_id: &[u8; 16],
        item_id: &[u8; 16],
        revision: &Revision,
        index: u32,
        total: u32,
    ) -> Self {
        let mut aad = Self::labeled(b"rs-pass/v2/item/chunk", &[vault_id, item_id]).with(revision);
        aad.0.extend_from_slice(&index.to_be_bytes());
        aad.0.extend_from_slice(&total.to_be_bytes());
        aad
    }

    fn with(mut self, revision: &Revision) -> Self {
        self.0.extend_from_slice(&revision.wall_ms.to_be_bytes());
        self.0.extend_from_slice(&revision.counter.to_be_bytes());
        self.0.extend_from_slice(&revision.device);
        self
    }

    /// Vault key of an earlier key epoch, wrapped under the current vault key.
    #[must_use]
    pub fn retired_vault_key(vault_id: &[u8; 16], epoch: u32) -> Self {
        let mut out = Self::labeled(b"rs-pass/v1/wrap/retired-vault", &[vault_id]);
        out.0.extend_from_slice(&epoch.to_be_bytes());
        out
    }

    /// Index key of an earlier key epoch, wrapped under the current vault key.
    #[must_use]
    pub fn retired_index_key(vault_id: &[u8; 16], epoch: u32) -> Self {
        let mut out = Self::labeled(b"rs-pass/v1/wrap/retired-index", &[vault_id]);
        out.0.extend_from_slice(&epoch.to_be_bytes());
        out
    }

    /// Dev-secret value: file id, then the CBOR path (the only variable-length part, last).
    #[must_use]
    pub fn dev_value(file_id: &[u8; 16], path_cbor: &[u8]) -> Self {
        let mut out = Self::labeled(b"rs-pass/v1/dev/value", &[file_id]);
        out.0.extend_from_slice(path_cbor);
        out
    }

    /// Dev-secret file digest.
    #[must_use]
    pub fn dev_digest(file_id: &[u8; 16]) -> Self {
        Self::labeled(b"rs-pass/v1/dev/digest", &[file_id])
    }

    /// Recovery state for a scheduled credential rotation.
    #[must_use]
    pub fn rotation_job(id: &[u8; 16]) -> Self {
        Self::labeled(b"rs-pass/v1/rotation/job", &[id])
    }

    /// Dev-secret data key wrapped by a vault key.
    #[must_use]
    pub fn data_key_vault(vault_id: &[u8; 16], file_id: &[u8; 16]) -> Self {
        Self::labeled(b"rs-pass/v1/wrap/data-vault", &[vault_id, file_id])
    }

    /// KEK wrapped by a [`crate::HardwareWrapKey`] for biometric unlock; device-local.
    #[must_use]
    pub fn biometric_kek(vault_id: &[u8; 16]) -> Self {
        Self::labeled(b"rs-pass/v1/wrap/biometric", &[vault_id])
    }

    /// Secret Key wrapped by a password and `YubiKey` response; device-local.
    #[must_use]
    pub fn yubikey_secret_key(vault_id: &[u8; 16], slot: u8) -> Self {
        let mut aad = Self::labeled(b"rs-pass/v1/wrap/yubikey", &[vault_id]);
        aad.0.push(slot);
        aad
    }

    /// Locked index (index keys + user signing key) sealed under the device suggest key;
    /// device-local.
    #[must_use]
    pub fn locked_index(vault_id: &[u8; 16]) -> Self {
        Self::labeled(b"rs-pass/v1/wrap/locked-index", &[vault_id])
    }

    /// Export file: binds the whole fixed-length file header.
    #[must_use]
    pub fn export(header: &[u8]) -> Self {
        Self([b"rs-pass/v1/export".as_slice(), header].concat())
    }

    pub(crate) fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

struct Derived {
    cipher: XChaCha20Poly1305,
    commitment: Zeroizing<[u8; COMMIT_LEN]>,
}

fn derive(key: &[u8; KEY_LEN], nonce: &[u8; NONCE_LEN]) -> Result<Derived> {
    let mut okm = Zeroizing::new([0u8; KEY_LEN + COMMIT_LEN]);
    Hkdf::<Sha256>::new(Some(nonce), key)
        .expand(INFO, okm.as_mut())
        .map_err(|_| Error::Kdf)?;
    let (subkey, commit) = okm.split_at(KEY_LEN);
    let cipher = XChaCha20Poly1305::new_from_slice(subkey).map_err(|_| Error::Kdf)?;
    let mut commitment = Zeroizing::new([0u8; COMMIT_LEN]);
    commitment.copy_from_slice(commit);
    Ok(Derived { cipher, commitment })
}

fn full_aad(header: &[u8], aad: &Aad) -> Vec<u8> {
    [header, aad.as_bytes()].concat()
}

/// Encrypt `plaintext` under `key`, binding `aad`.
///
/// # Errors
/// [`Error::Rng`] if no nonce can be drawn, [`Error::Encrypt`] if the input exceeds AEAD limits.
pub fn seal(key: &impl SymmetricKey, plaintext: &[u8], aad: &Aad) -> Result<Vec<u8>> {
    seal_with_nonce(key, rng::array()?, plaintext, aad)
}

fn seal_with_nonce(
    key: &impl SymmetricKey,
    nonce: [u8; NONCE_LEN],
    plaintext: &[u8],
    aad: &Aad,
) -> Result<Vec<u8>> {
    let derived = derive(expose(key), &nonce)?;
    let mut out = Vec::with_capacity(HEADER_LEN + plaintext.len() + TAG_LEN);
    out.push(VERSION);
    out.extend_from_slice(&nonce);
    out.extend_from_slice(derived.commitment.as_ref());
    let full = full_aad(&out, aad);
    // Keep plaintext in the caller's buffer and write ciphertext directly to its final slot.
    out.resize(HEADER_LEN + plaintext.len(), 0);
    let (_, body) = out.split_at_mut(HEADER_LEN);
    let buffer = InOutBuf::new(plaintext, body).map_err(|_| Error::Encrypt)?;
    let tag = derived
        .cipher
        .encrypt_inout_detached(&XNonce::from(nonce), &full, buffer)
        .map_err(|_| Error::Encrypt)?;
    out.extend_from_slice(&tag);
    Ok(out)
}

/// Decrypt a [`seal`] output. Commitment is checked in constant time before decryption.
///
/// # Errors
/// [`Error::Format`] for a truncated blob or unknown version, [`Error::Decrypt`] otherwise.
pub fn open(key: &impl SymmetricKey, blob: &[u8], aad: &Aad) -> Result<SecretSlice<u8>> {
    if blob.len() < HEADER_LEN + TAG_LEN {
        return Err(Error::Format);
    }
    let (header, body) = blob.split_at(HEADER_LEN);
    let (version, rest) = header.split_first().ok_or(Error::Format)?;
    if *version != VERSION {
        return Err(Error::Format);
    }
    let (nonce, commitment) = rest.split_at(NONCE_LEN);
    let nonce: [u8; NONCE_LEN] = nonce.try_into().map_err(|_| Error::Format)?;
    let derived = derive(expose(key), &nonce)?;
    if !bool::from(derived.commitment.as_slice().ct_eq(commitment)) {
        return Err(Error::Decrypt);
    }
    let (ct, tag) = body.split_at(body.len() - TAG_LEN);
    let tag = Tag::<XChaCha20Poly1305>::try_from(tag).map_err(|_| Error::Format)?;
    // Decrypt straight into the exact-size secret box: a `Vec` with spare capacity would be
    // reallocated by `SecretSlice::from`, freeing an unzeroized plaintext copy.
    let mut plain = SecretSlice::from(vec![0u8; ct.len()]);
    let buffer = InOutBuf::new(ct, plain.expose_secret_mut()).map_err(|_| Error::Format)?;
    derived
        .cipher
        .decrypt_inout_detached(&XNonce::from(nonce), &full_aad(header, aad), buffer, &tag)
        .map_err(|_| Error::Decrypt)?;
    Ok(plain)
}

/// Wrap `key` under `wrapping`.
///
/// # Errors
/// As [`seal`].
pub fn wrap_key(
    wrapping: &impl SymmetricKey,
    key: &impl SymmetricKey,
    aad: &Aad,
) -> Result<Vec<u8>> {
    seal(wrapping, expose(key), aad)
}

/// Unwrap a key produced by [`wrap_key`].
///
/// # Errors
/// As [`open`]; [`Error::Format`] if the plaintext is not a 256-bit key.
pub fn unwrap_key<K: SymmetricKey>(
    wrapping: &impl SymmetricKey,
    blob: &[u8],
    aad: &Aad,
) -> Result<K> {
    let plain = open(wrapping, blob, aad)?;
    let bytes: [u8; KEY_LEN] = plain
        .expose_secret()
        .try_into()
        .map_err(|_| Error::Format)?;
    Ok(K::from_raw(SecretBox::new(Box::new(bytes))))
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;
    use crate::key::sealed::Raw;
    use crate::{IndexKey, ItemKey, VaultKey};

    const VAULT: [u8; 16] = [1; 16];
    const ITEM: [u8; 16] = [2; 16];
    const REV: Revision = Revision {
        wall_ms: 1,
        counter: 0,
        device: [3; 16],
    };

    proptest! {
        #[test]
        fn seal_open_round_trips(plain in proptest::collection::vec(any::<u8>(), 0..512)) {
            let key = ItemKey::generate()?;
            let aad = Aad::item_secret(&VAULT, &ITEM, &REV);
            let blob = seal(&key, &plain, &aad)?;
            let opened = open(&key, &blob, &aad)?;
            prop_assert_eq!(opened.expose_secret(), plain.as_slice());
        }

        #[test]
        fn any_flipped_bit_fails(plain in proptest::collection::vec(any::<u8>(), 0..64), pos in any::<prop::sample::Index>(), bit in 0u8..8) {
            let key = ItemKey::generate()?;
            let aad = Aad::item_secret(&VAULT, &ITEM, &REV);
            let mut blob = seal(&key, &plain, &aad)?;
            let i = pos.index(blob.len());
            if let Some(b) = blob.get_mut(i) { *b ^= 1 << bit; }
            prop_assert!(open(&key, &blob, &aad).is_err());
        }
    }

    /// Independent vector (`PyNaCl` XChaCha20-Poly1305 + stdlib HKDF) pinning wire format v1.
    #[test]
    fn matches_reference_vector() -> Result<()> {
        let mut raw = [0u8; KEY_LEN];
        raw.iter_mut().zip(0u8..).for_each(|(b, i)| *b = i);
        let key = ItemKey::from_raw(SecretBox::new(Box::new(raw)));
        let mut nonce = [0u8; NONCE_LEN];
        nonce.iter_mut().zip(100u8..).for_each(|(b, i)| *b = i);
        let blob = seal_with_nonce(
            &key,
            nonce,
            b"hunter2",
            // The AAD the vector was computed with (item secret before revision binding).
            &Aad::labeled(b"rs-pass/v1/item/secret", &[&VAULT, &ITEM]),
        )?;
        let expected = concat!(
            "016465666768696a6b6c6d6e6f707172737475767778797a7b",
            "be5b79c68f03ac0f3630511be172558ed45e48399b6b7515bf50c4f3aadfd9d7",
            "a909a7e81341593c8ee575cf24ed4e90a863ed431c1846",
        );
        let expected: Vec<u8> = expected
            .as_bytes()
            .chunks(2)
            .filter_map(|pair| u8::from_str_radix(core::str::from_utf8(pair).ok()?, 16).ok())
            .collect();
        assert_eq!(blob, expected);
        Ok(())
    }

    #[test]
    fn wrong_key_is_rejected() -> Result<()> {
        let aad = Aad::item_index(&VAULT, &ITEM, &REV);
        let blob = seal(&IndexKey::generate()?, b"x", &aad)?;
        assert_eq!(
            open(&IndexKey::generate()?, &blob, &aad).err(),
            Some(Error::Decrypt)
        );
        Ok(())
    }

    #[test]
    fn other_context_is_rejected() -> Result<()> {
        let key = ItemKey::generate()?;
        let blob = seal(&key, b"x", &Aad::item_secret(&VAULT, &ITEM, &REV))?;
        assert!(open(&key, &blob, &Aad::item_index(&VAULT, &ITEM, &REV)).is_err());
        // Another revision of the same item: an older ciphertext can't stand in for it.
        for other in [
            Revision { wall_ms: 2, ..REV },
            Revision { counter: 1, ..REV },
            Revision {
                device: [4; 16],
                ..REV
            },
        ] {
            assert!(open(&key, &blob, &Aad::item_secret(&VAULT, &ITEM, &other)).is_err());
        }
        Ok(())
    }

    #[test]
    fn wrapped_key_unwraps_to_same_key() -> Result<()> {
        let vault = VaultKey::generate()?;
        let item = ItemKey::generate()?;
        let aad = Aad::item_key(&VAULT, &ITEM, &REV);
        let back: ItemKey = unwrap_key(&vault, &wrap_key(&vault, &item, &aad)?, &aad)?;
        assert_eq!(expose(&back), expose(&item));
        Ok(())
    }

    #[test]
    fn truncated_blob_is_format_error() -> Result<()> {
        let key = ItemKey::generate()?;
        assert_eq!(
            open(&key, &[VERSION; HEADER_LEN], &Aad::keyset(&VAULT)).err(),
            Some(Error::Format)
        );
        Ok(())
    }
}
