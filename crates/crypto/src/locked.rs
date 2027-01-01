//! Locked index: index keys and the user signing public key sealed under the device suggest
//! key, for suggestions while the vault is locked (`crypto.md` § Mobile device keys).

use secrecy::{ExposeSecret, SecretBox};
use zeroize::Zeroizing;

use crate::aead::{Aad, open, seal};
use crate::key::{KEY_LEN, SymmetricKey, expose, sealed};
use crate::{Error, IndexKey, Result, VerifyingKey};

/// Device-bound key for locked suggestions (`crypto.md` § Mobile device keys). Held by the
/// OS without user presence; never synced.
#[derive(Debug)]
pub struct SuggestKey(SecretBox<[u8; KEY_LEN]>);

impl sealed::Raw for SuggestKey {
    fn raw(&self) -> &SecretBox<[u8; KEY_LEN]> {
        &self.0
    }
    fn from_raw(bytes: SecretBox<[u8; KEY_LEN]>) -> Self {
        Self(bytes)
    }
}

impl SymmetricKey for SuggestKey {}

impl SuggestKey {
    /// Raw bytes, only for an OS device key store. Never store, log or send them in clear.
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

/// Seal `user || index_keys` (current first, then retired newest first) for `vault_id`.
///
/// # Errors
/// As [`seal`].
pub fn seal_locked_index(
    key: &SuggestKey,
    vault_id: &[u8; 16],
    user: &VerifyingKey,
    index_keys: &[&IndexKey],
) -> Result<Vec<u8>> {
    let len = KEY_LEN * (1 + index_keys.len());
    let mut plain = Zeroizing::new(Vec::with_capacity(len));
    plain.extend_from_slice(&user.to_bytes());
    for k in index_keys {
        plain.extend_from_slice(expose(*k));
    }
    seal(key, &plain, &Aad::locked_index(vault_id))
}

/// Inverse of [`seal_locked_index`]: user signing key and index keys in sealed order.
///
/// # Errors
/// As [`open`]; [`Error::Format`] if the plaintext is not a key and at least one index key.
pub fn open_locked_index(
    key: &SuggestKey,
    vault_id: &[u8; 16],
    blob: &[u8],
) -> Result<(VerifyingKey, Vec<IndexKey>)> {
    let plain = open(key, blob, &Aad::locked_index(vault_id))?;
    let bytes = plain.expose_secret();
    if bytes.len() < 2 * KEY_LEN || bytes.len() % KEY_LEN != 0 {
        return Err(Error::Format);
    }
    let (chunks, _) = bytes.as_chunks::<KEY_LEN>();
    let (user, keys) = chunks.split_first().ok_or(Error::Format)?;
    let user = VerifyingKey::from_bytes(user)?;
    let keys = keys
        .iter()
        .map(|chunk| {
            <IndexKey as sealed::Raw>::from_raw(SecretBox::init_with_mut(
                |k: &mut [u8; KEY_LEN]| k.copy_from_slice(chunk),
            ))
        })
        .collect();
    Ok((user, keys))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::SigningKey;

    const VAULT: [u8; 16] = [3; 16];

    #[test]
    fn locked_index_round_trips_in_order() -> Result<()> {
        let key = SuggestKey::generate()?;
        let user = SigningKey::generate()?.verifying_key();
        let (a, b) = (IndexKey::generate()?, IndexKey::generate()?);
        let blob = seal_locked_index(&key, &VAULT, &user, &[&a, &b])?;
        let (back, keys) = open_locked_index(&key, &VAULT, &blob)?;
        assert_eq!(back, user);
        let raw: Vec<&[u8; KEY_LEN]> = keys.iter().map(expose).collect();
        assert_eq!(raw, vec![expose(&a), expose(&b)]);
        Ok(())
    }

    #[test]
    fn wrong_key_or_vault_fails() -> Result<()> {
        let key = SuggestKey::generate()?;
        let user = SigningKey::generate()?.verifying_key();
        let blob = seal_locked_index(&key, &VAULT, &user, &[&IndexKey::generate()?])?;
        let other = SuggestKey::from_bytes(&SuggestKey::generate()?.to_bytes());
        assert_eq!(
            open_locked_index(&other, &VAULT, &blob).err(),
            Some(Error::Decrypt)
        );
        assert_eq!(
            open_locked_index(&key, &[4; 16], &blob).err(),
            Some(Error::Decrypt)
        );
        let copy = SuggestKey::from_bytes(&key.to_bytes());
        assert!(open_locked_index(&copy, &VAULT, &blob).is_ok());
        Ok(())
    }

    #[test]
    fn no_index_key_is_malformed() -> Result<()> {
        let key = SuggestKey::generate()?;
        let user = SigningKey::generate()?.verifying_key();
        let blob = seal_locked_index(&key, &VAULT, &user, &[])?;
        assert_eq!(
            open_locked_index(&key, &VAULT, &blob).err(),
            Some(Error::Format)
        );
        Ok(())
    }
}
