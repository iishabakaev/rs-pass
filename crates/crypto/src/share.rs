//! User keyset and HPKE vault-key sharing, `docs/tech/crypto.md` § HPKE.

mod recipient;

pub use recipient::{RecipientPublic, RecipientSecret};

use hpke::aead::{AeadTag, ChaCha20Poly1305};
use hpke::inout::InOutBuf;
use hpke::kdf::HkdfSha256;
use hpke::kem::XWing;
use hpke::{Deserializable, Kem, OpModeR, OpModeS, Serializable};
use secrecy::{ExposeSecret, ExposeSecretMut, SecretBox};
use zeroize::Zeroizing;

use crate::aead::{Aad, open, seal};
use crate::key::{KEY_LEN, SymmetricKey, expose};
use crate::sign::SigningKey;
use crate::{DataKey, Error, Kek, Result, VaultKey, VerifyingKey, rng};

type XWingPrivate = <XWing as Kem>::PrivateKey;
type XWingPublic = <XWing as Kem>::PublicKey;

const VERSION: u8 = 0x01;
const INFO: &[u8] = b"rs-pass/v1/hpke/vault-key";
const DATA_KEY_INFO: &[u8] = b"rs-pass/v1/hpke/data-key";
const PUBKEY_PREFIX: &str = "rspk1-";
const SEED_LEN: usize = 32;

/// Per-user private keys: X-Wing (receives vault keys) and Ed25519 (signs).
#[derive(Debug)]
pub struct UserKeyset {
    xwing_seed: SecretBox<[u8; SEED_LEN]>,
    signing: SigningKey,
}

/// Public half of [`UserKeyset`], shared with vault members.
#[derive(Clone, PartialEq, Eq)]
pub struct UserPublicKey {
    xwing: XWingPublic,
    signing: VerifyingKey,
}

impl core::fmt::Debug for UserPublicKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("UserPublicKey")
            .field("signing", &self.signing)
            .finish_non_exhaustive()
    }
}

impl UserKeyset {
    /// # Errors
    /// [`Error::Rng`] if the OS generator fails.
    pub fn generate() -> Result<Self> {
        Ok(Self {
            xwing_seed: SecretBox::new(Box::new(rng::array()?)),
            signing: SigningKey::generate()?,
        })
    }

    fn xwing_private(&self) -> Result<XWingPrivate> {
        XWingPrivate::from_bytes(self.xwing_seed.expose_secret()).map_err(|_| Error::Format)
    }

    /// # Errors
    /// [`Error::Format`] if the stored seed is unusable.
    pub fn public_key(&self) -> Result<UserPublicKey> {
        Ok(UserPublicKey {
            xwing: XWing::sk_to_pk(&self.xwing_private()?),
            signing: self.signing.verifying_key(),
        })
    }

    #[must_use]
    pub fn signing_key(&self) -> &SigningKey {
        &self.signing
    }

    /// X-Wing seed ‖ Ed25519 seed, only for a service account token
    /// (`docs/tech/machine-secrets.md`). Never store or log it elsewhere.
    #[must_use]
    pub fn to_seeds(&self) -> Zeroizing<[u8; 2 * SEED_LEN]> {
        let mut out = Zeroizing::new([0u8; 2 * SEED_LEN]);
        let (x, s) = out.split_at_mut(SEED_LEN);
        x.copy_from_slice(self.xwing_seed.expose_secret());
        s.copy_from_slice(self.signing.seed().as_ref());
        out
    }

    /// Inverse of [`Self::to_seeds`].
    ///
    /// # Errors
    /// [`Error::Format`] if the X-Wing seed is unusable.
    pub fn from_seeds(seeds: &Zeroizing<[u8; 2 * SEED_LEN]>) -> Result<Self> {
        let (x, s) = seeds.split_at(SEED_LEN);
        let xwing: [u8; SEED_LEN] = x.try_into().map_err(|_| Error::Format)?;
        let signing: Zeroizing<[u8; SEED_LEN]> =
            Zeroizing::new(s.try_into().map_err(|_| Error::Format)?);
        let keyset = Self {
            xwing_seed: SecretBox::new(Box::new(xwing)),
            signing: SigningKey::from_seed(&signing),
        };
        keyset.public_key()?;
        Ok(keyset)
    }

    /// Seal under the KEK for storage and sync.
    ///
    /// # Errors
    /// As [`seal`].
    pub fn wrap(&self, kek: &Kek, user_id: &[u8; 16]) -> Result<Vec<u8>> {
        let mut plain = Zeroizing::new([0u8; 2 * SEED_LEN]);
        let (x, s) = plain.split_at_mut(SEED_LEN);
        x.copy_from_slice(self.xwing_seed.expose_secret());
        s.copy_from_slice(self.signing.seed().as_ref());
        seal(kek, plain.as_ref(), &Aad::keyset(user_id))
    }

    /// # Errors
    /// [`Error::Decrypt`] on wrong KEK or tampering, [`Error::Format`] on bad length.
    pub fn unwrap(kek: &Kek, blob: &[u8], user_id: &[u8; 16]) -> Result<Self> {
        let plain = open(kek, blob, &Aad::keyset(user_id))?;
        let bytes = plain.expose_secret();
        if bytes.len() != 2 * SEED_LEN {
            return Err(Error::Format);
        }
        let (x, s) = bytes.split_at(SEED_LEN);
        let xwing: [u8; SEED_LEN] = x.try_into().map_err(|_| Error::Format)?;
        let signing: Zeroizing<[u8; SEED_LEN]> =
            Zeroizing::new(s.try_into().map_err(|_| Error::Format)?);
        Ok(Self {
            xwing_seed: SecretBox::new(Box::new(xwing)),
            signing: SigningKey::from_seed(&signing),
        })
    }
}

impl UserPublicKey {
    #[must_use]
    pub fn signing(&self) -> &VerifyingKey {
        &self.signing
    }

    /// SHA-256 of the X-Wing public key: identifies a recipient without the 1.2 KB key.
    #[must_use]
    pub fn fingerprint(&self) -> [u8; 32] {
        use sha2::Digest;
        sha2::Sha256::digest(self.xwing.to_bytes()).into()
    }

    /// Shareable text: `rspk1-` + base32 (lowercase, unpadded) of X-Wing key || Ed25519 key.
    #[must_use]
    pub fn to_text(&self) -> String {
        use base32ct::{Base32Unpadded, Encoding};
        let bytes = [self.xwing_bytes().as_slice(), &self.signing.to_bytes()].concat();
        format!("{PUBKEY_PREFIX}{}", Base32Unpadded::encode_string(&bytes))
    }

    /// # Errors
    /// [`Error::PublicKey`] on a wrong prefix, encoding or key.
    pub fn parse(text: &str) -> Result<Self> {
        use base32ct::{Base32Unpadded, Encoding};
        let body = text
            .trim()
            .strip_prefix(PUBKEY_PREFIX)
            .ok_or(Error::PublicKey)?;
        let bytes =
            Base32Unpadded::decode_vec(&body.to_ascii_lowercase()).map_err(|_| Error::PublicKey)?;
        let split = bytes.len().checked_sub(32).ok_or(Error::PublicKey)?;
        let (xwing, signing) = bytes.split_at(split);
        let signing: [u8; 32] = signing.try_into().map_err(|_| Error::PublicKey)?;
        Self::from_parts(xwing, &signing)
    }

    #[must_use]
    pub fn xwing_bytes(&self) -> Vec<u8> {
        self.xwing.to_bytes().to_vec()
    }

    /// # Errors
    /// [`Error::PublicKey`] if either key is malformed.
    pub fn from_parts(xwing: &[u8], signing: &[u8; 32]) -> Result<Self> {
        Ok(Self {
            xwing: XWingPublic::from_bytes(xwing).map_err(|_| Error::PublicKey)?,
            signing: VerifyingKey::from_bytes(signing)?,
        })
    }
}

fn hpke_aad(vault_id: &[u8; 16], user_id: &[u8; 16]) -> [u8; 32] {
    let mut aad = [0u8; 32];
    let (v, u) = aad.split_at_mut(16);
    v.copy_from_slice(vault_id);
    u.copy_from_slice(user_id);
    aad
}

fn hpke_seal(
    recipient: &XWingPublic,
    info: &[u8],
    payload: &[u8; KEY_LEN],
    aad: &[u8],
) -> Result<Vec<u8>> {
    let mut ct = [0; KEY_LEN];
    let buffer = InOutBuf::new(payload, &mut ct).map_err(|_| Error::Encrypt)?;
    let (enc, tag) = hpke::single_shot_seal_inout_detached::<ChaCha20Poly1305, HkdfSha256, XWing>(
        &OpModeS::Base,
        recipient,
        info,
        buffer,
        aad,
    )
    .map_err(|_| Error::Encrypt)?;
    Ok([&[VERSION][..], &enc.to_bytes(), &ct, &tag.to_bytes()].concat())
}

fn hpke_open_key<K: SymmetricKey>(
    private: &XWingPrivate,
    blob: &[u8],
    info: &[u8],
    aad: &[u8],
) -> Result<K> {
    let enc_len = <<XWing as Kem>::EncappedKey as Serializable>::size();
    let [VERSION, rest @ ..] = blob else {
        return Err(Error::Format);
    };
    if rest.len() != enc_len + KEY_LEN + AeadTag::<ChaCha20Poly1305>::size() {
        return Err(Error::Format);
    }
    let (enc, ct) = rest.split_at(enc_len);
    let enc = <XWing as Kem>::EncappedKey::from_bytes(enc).map_err(|_| Error::Format)?;
    let (ciphertext, tag) = ct.split_at(KEY_LEN);
    let tag = AeadTag::from_bytes(tag).map_err(|_| Error::Format)?;
    // The final key box also zeroizes partial output on authentication failure.
    let mut plain = SecretBox::<[u8; KEY_LEN]>::default();
    let buffer = InOutBuf::new(ciphertext, plain.expose_secret_mut()).map_err(|_| Error::Format)?;
    hpke::single_shot_open_inout_detached::<ChaCha20Poly1305, HkdfSha256, XWing>(
        &OpModeR::Base,
        private,
        &enc,
        info,
        buffer,
        aad,
        &tag,
    )
    .map_err(|_| Error::Decrypt)?;
    Ok(K::from_raw(plain))
}

/// HPKE-wrap a vault key to a member. Output: `0x01 || enc || ct_tag`.
///
/// # Errors
/// [`Error::Encrypt`] if encapsulation fails.
pub fn seal_vault_key(
    recipient: &UserPublicKey,
    key: &VaultKey,
    vault_id: &[u8; 16],
    user_id: &[u8; 16],
) -> Result<Vec<u8>> {
    hpke_seal(
        &recipient.xwing,
        INFO,
        expose(key),
        &hpke_aad(vault_id, user_id),
    )
}

/// Open a [`seal_vault_key`] blob with the member's keyset.
///
/// # Errors
/// [`Error::Format`] on bad framing, [`Error::Decrypt`] otherwise.
pub fn open_vault_key(
    keyset: &UserKeyset,
    blob: &[u8],
    vault_id: &[u8; 16],
    user_id: &[u8; 16],
) -> Result<VaultKey> {
    hpke_open_key(
        &keyset.xwing_private()?,
        blob,
        INFO,
        &hpke_aad(vault_id, user_id),
    )
}

fn data_key_aad(recipient: &UserPublicKey, file_id: &[u8; 16]) -> Vec<u8> {
    [file_id.as_slice(), &recipient.fingerprint()].concat()
}

/// HPKE-wrap a dev-secret file's data key to a user (`crypto.md` § Dev secret files).
///
/// # Errors
/// [`Error::Encrypt`] if encapsulation fails.
pub fn seal_data_key(
    recipient: &UserPublicKey,
    key: &DataKey,
    file_id: &[u8; 16],
) -> Result<Vec<u8>> {
    hpke_seal(
        &recipient.xwing,
        DATA_KEY_INFO,
        expose(key),
        &data_key_aad(recipient, file_id),
    )
}

/// # Errors
/// [`Error::Format`] on bad framing, [`Error::Decrypt`] if not addressed to `keyset`.
pub fn open_data_key(keyset: &UserKeyset, blob: &[u8], file_id: &[u8; 16]) -> Result<DataKey> {
    let aad = data_key_aad(&keyset.public_key()?, file_id);
    hpke_open_key(&keyset.xwing_private()?, blob, DATA_KEY_INFO, &aad)
}

/// Wrap an emergency snapshot data key for the chosen contact.
///
/// # Errors
/// HPKE encryption failed.
pub fn seal_emergency_key(
    recipient: &UserPublicKey,
    key: &DataKey,
    id: &[u8; 16],
) -> Result<Vec<u8>> {
    hpke_seal(
        &recipient.xwing,
        b"rs-pass/v1/emergency-snapshot",
        expose(key),
        &data_key_aad(recipient, id),
    )
}

/// Open a data key addressed to this emergency contact.
///
/// # Errors
/// The envelope is invalid or addressed to a different contact.
pub fn open_emergency_key(keyset: &UserKeyset, blob: &[u8], id: &[u8; 16]) -> Result<DataKey> {
    let aad = data_key_aad(&keyset.public_key()?, id);
    hpke_open_key(
        &keyset.xwing_private()?,
        blob,
        b"rs-pass/v1/emergency-snapshot",
        &aad,
    )
}

const ACTIVITY_KEY_INFO: &[u8] = b"rs-pass/v1/hpke/human-activity";

fn activity_key_aad(vault: &[u8; 16], device: &[u8; 16], user: &[u8; 16]) -> Vec<u8> {
    [vault.as_slice(), device.as_slice(), user.as_slice()].concat()
}

/// Wrap one activity snapshot's data key to a current vault owner.
///
/// # Errors
/// HPKE encapsulation failure.
pub fn seal_activity_key(
    recipient: &UserPublicKey,
    key: &DataKey,
    vault: &[u8; 16],
    device: &[u8; 16],
    user: &[u8; 16],
) -> Result<Vec<u8>> {
    hpke_seal(
        &recipient.xwing,
        ACTIVITY_KEY_INFO,
        expose(key),
        &activity_key_aad(vault, device, user),
    )
}

/// Open an activity snapshot data key sealed to this user.
///
/// # Errors
/// Malformed or unauthenticated HPKE envelope.
pub fn open_activity_key(
    keyset: &UserKeyset,
    blob: &[u8],
    vault: &[u8; 16],
    device: &[u8; 16],
    user: &[u8; 16],
) -> Result<DataKey> {
    hpke_open_key(
        &keyset.xwing_private()?,
        blob,
        ACTIVITY_KEY_INFO,
        &activity_key_aad(vault, device, user),
    )
}

#[cfg(test)]
mod known_answers;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::SymmetricKey;

    const VAULT: [u8; 16] = [7; 16];
    const USER: [u8; 16] = [9; 16];

    #[test]
    fn member_opens_shared_vault_key() -> Result<()> {
        let member = UserKeyset::generate()?;
        let key = VaultKey::generate()?;
        let blob = seal_vault_key(&member.public_key()?, &key, &VAULT, &USER)?;
        assert_eq!(
            expose(&open_vault_key(&member, &blob, &VAULT, &USER)?),
            expose(&key)
        );
        Ok(())
    }

    #[test]
    fn other_user_or_vault_cannot_open() -> Result<()> {
        let member = UserKeyset::generate()?;
        let blob = seal_vault_key(&member.public_key()?, &VaultKey::generate()?, &VAULT, &USER)?;
        assert!(open_vault_key(&UserKeyset::generate()?, &blob, &VAULT, &USER).is_err());
        assert!(open_vault_key(&member, &blob, &USER, &USER).is_err());
        Ok(())
    }

    #[test]
    fn data_key_opens_only_for_its_recipient_and_file() -> Result<()> {
        let alice = UserKeyset::generate()?;
        let key = DataKey::generate()?;
        let blob = seal_data_key(&alice.public_key()?, &key, &[1; 16])?;
        assert_eq!(
            expose(&open_data_key(&alice, &blob, &[1; 16])?),
            expose(&key)
        );
        assert!(open_data_key(&alice, &blob, &[2; 16]).is_err());
        assert!(open_data_key(&UserKeyset::generate()?, &blob, &[1; 16]).is_err());
        Ok(())
    }

    #[test]
    fn public_key_text_round_trips() -> Result<()> {
        let public = UserKeyset::generate()?.public_key()?;
        assert_eq!(UserPublicKey::parse(&public.to_text())?, public);
        assert!(UserPublicKey::parse("rspk1-aaaa").is_err());
        Ok(())
    }

    #[test]
    fn keyset_survives_kek_wrap() -> Result<()> {
        let kek = Kek::generate()?;
        let keyset = UserKeyset::generate()?;
        let back = UserKeyset::unwrap(&kek, &keyset.wrap(&kek, &USER)?, &USER)?;
        assert_eq!(back.public_key()?, keyset.public_key()?);
        Ok(())
    }
}
