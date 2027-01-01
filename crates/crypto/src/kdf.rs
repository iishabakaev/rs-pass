//! Password + Secret Key to KEK, `docs/tech/crypto.md` § Password and Secret Key.

use argon2::{Algorithm, Argon2, Params, Version};
use hkdf::Hkdf;
use secrecy::{ExposeSecret, SecretBox, SecretString};
use sha2::Sha256;
use unicode_normalization::UnicodeNormalization;
use zeroize::Zeroizing;

use crate::key::{KEY_LEN, sealed::Raw};
use crate::{Aad, Error, ExportKey, HardwareWrapKey, Kek, Result, SecretKey, open, rng, seal};

const KEK_INFO: &[u8] = b"rs-pass/v1/kek";
const EXPORT_INFO: &[u8] = b"rs-pass/v1/export";
const HARDWARE_WRAP_INFO: &[u8] = b"rs-pass/v1/biometric/wrap";
const YUBIKEY_WRAP_INFO: &[u8] = b"rs-pass/v1/yubikey/wrap";
/// Shortest accepted hardware secret (an RSA-2048 signature is 256 bytes).
const MIN_HARDWARE_SECRET: usize = 32;

/// Argon2id cost. Only the v1 production set exists outside `test-util`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KdfParams {
    m_cost_kib: u32,
    t_cost: u32,
    p_cost: u32,
}

impl KdfParams {
    /// RFC 9106 second recommended option: m=64 MiB, t=3, p=4.
    pub const V1: Self = Self {
        m_cost_kib: 64 * 1024,
        t_cost: 3,
        p_cost: 4,
    };

    /// Fast, insecure parameters for tests.
    #[cfg(any(test, feature = "test-util"))]
    #[must_use]
    pub const fn insecure_for_tests() -> Self {
        Self {
            m_cost_kib: 8,
            t_cost: 1,
            p_cost: 1,
        }
    }

    /// Parameters read from a stored header; `None` unless they are a known set
    /// (V1, or the test set when built with `test-util`). Blocks downgrade and denial of service via headers.
    #[must_use]
    pub fn known(m_cost_kib: u32, t_cost: u32, p_cost: u32) -> Option<Self> {
        let candidate = Self {
            m_cost_kib,
            t_cost,
            p_cost,
        };
        #[cfg(any(test, feature = "test-util"))]
        if candidate == Self::insecure_for_tests() {
            return Some(candidate);
        }
        (candidate == Self::V1).then_some(candidate)
    }

    #[must_use]
    pub const fn m_cost_kib(&self) -> u32 {
        self.m_cost_kib
    }

    #[must_use]
    pub const fn t_cost(&self) -> u32 {
        self.t_cost
    }

    #[must_use]
    pub const fn p_cost(&self) -> u32 {
        self.p_cost
    }
}

/// Per-account Argon2 salt, stored in clear in the vault header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Salt([u8; 16]);

impl Salt {
    /// # Errors
    /// [`Error::Rng`] if the OS generator fails.
    pub fn generate() -> Result<Self> {
        rng::array().map(Self)
    }

    #[must_use]
    pub const fn from_bytes(bytes: [u8; 16]) -> Self {
        Self(bytes)
    }

    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 16] {
        &self.0
    }
}

fn stretch(
    password: &SecretString,
    salt: &Salt,
    params: &KdfParams,
) -> Result<Zeroizing<[u8; KEY_LEN]>> {
    let raw = password.expose_secret();
    // Exact size up front: NFKC can expand a character 18-fold, and growing the `String`
    // would free an unzeroized copy of the password.
    let len = raw.nfkc().map(char::len_utf8).sum();
    let mut normalized = Zeroizing::new(String::with_capacity(len));
    normalized.extend(raw.nfkc());
    let argon_params = Params::new(
        params.m_cost_kib,
        params.t_cost,
        params.p_cost,
        Some(KEY_LEN),
    )
    .map_err(|_| Error::Kdf)?;
    let mut stretched = Zeroizing::new([0u8; KEY_LEN]);
    Argon2::new(Algorithm::Argon2id, Version::V0x13, argon_params)
        .hash_password_into(normalized.as_bytes(), &salt.0, stretched.as_mut())
        .map_err(|_| Error::Kdf)?;
    Ok(stretched)
}

fn expand<K: Raw>(ikm: &[u8], salt: Option<&[u8]>, info: &[u8]) -> Result<K> {
    let mut key = Box::new([0u8; KEY_LEN]);
    Hkdf::<Sha256>::new(salt, ikm)
        .expand(info, key.as_mut())
        .map_err(|_| Error::Kdf)?;
    Ok(K::from_raw(SecretBox::new(key)))
}

/// `kek = HKDF-SHA256(Argon2id(NFKC(password), salt), salt=secret_key, info="rs-pass/v1/kek")`.
///
/// # Errors
/// [`Error::Kdf`] if Argon2 rejects the parameters or cannot allocate.
pub fn derive_kek(
    password: &SecretString,
    secret_key: &SecretKey,
    salt: &Salt,
    params: &KdfParams,
) -> Result<Kek> {
    let stretched = stretch(password, salt, params)?;
    expand(stretched.as_ref(), Some(secret_key.expose()), KEK_INFO)
}

/// `key = HKDF-SHA256(Argon2id(NFKC(password), salt), salt=none, info="rs-pass/v1/export")`.
/// Password only: an export must open on a machine without the Secret Key.
///
/// # Errors
/// [`Error::Kdf`] if Argon2 rejects the parameters or cannot allocate.
pub fn derive_export_key(
    password: &SecretString,
    salt: &Salt,
    params: &KdfParams,
) -> Result<ExportKey> {
    let stretched = stretch(password, salt, params)?;
    expand(stretched.as_ref(), None, EXPORT_INFO)
}

/// Derive independent encryption and authorization keys from a snapshot link seed.
///
/// # Errors
/// Key derivation or Argon2 allocation failed.
pub fn share_link_keys(
    seed: &Zeroizing<[u8; 32]>,
    id: [u8; 16],
    passphrase: Option<&SecretString>,
) -> Result<(crate::DataKey, crate::SigningKey)> {
    let salt = Salt::from_bytes(id);
    let stretched = passphrase
        .map(|password| stretch(password, &salt, &KdfParams::V1))
        .transpose()?;
    let salt = stretched
        .as_ref()
        .map_or(salt.as_bytes().as_slice(), |key| key.as_ref());
    let key = expand(seed.as_ref(), Some(salt), b"rs-pass/v1/share-link/key")?;
    let mut signing = Zeroizing::new([0; 32]);
    Hkdf::<Sha256>::new(Some(salt), seed.as_ref())
        .expand(b"rs-pass/v1/share-link/signing", signing.as_mut())
        .map_err(|_| Error::Kdf)?;
    Ok((key, crate::SigningKey::from_seed(&signing)))
}

/// `key = HKDF-SHA256(ikm=secret, salt=none, info="rs-pass/v1/biometric/wrap")`, where `secret`
/// is reproducible only by OS hardware after user verification (Windows Hello signature over a
/// fixed challenge). `crypto.md` § Biometric unlock.
///
/// # Errors
/// [`Error::Kdf`] if `secret` is shorter than 32 bytes.
pub fn derive_hardware_wrap_key(secret: &[u8]) -> Result<HardwareWrapKey> {
    if secret.len() < MIN_HARDWARE_SECRET {
        return Err(Error::Kdf);
    }
    expand(secret, None, HARDWARE_WRAP_INFO)
}

/// Wrap an Emergency Kit Secret Key with the master password and a USB `YubiKey` response.
///
/// # Errors
/// Key derivation, randomness or sealing failed.
pub fn seal_yubikey_secret_key(
    password: &SecretString,
    response: &[u8; 20],
    salt: &Salt,
    params: &KdfParams,
    aad: &Aad,
    secret_key: &SecretKey,
) -> Result<Vec<u8>> {
    let stretched = stretch(password, salt, params)?;
    let wrap: HardwareWrapKey = expand(stretched.as_ref(), Some(response), YUBIKEY_WRAP_INFO)?;
    seal(&wrap, secret_key.expose(), aad)
}

/// Recover the Secret Key and derive the ordinary KEK with the same Argon2id result.
///
/// # Errors
/// Key derivation or authenticated opening failed.
pub fn open_yubikey_secret_key(
    password: &SecretString,
    response: &[u8; 20],
    salt: &Salt,
    params: &KdfParams,
    aad: &Aad,
    sealed: &[u8],
) -> Result<(SecretKey, Kek)> {
    let stretched = stretch(password, salt, params)?;
    let wrap: HardwareWrapKey = expand(stretched.as_ref(), Some(response), YUBIKEY_WRAP_INFO)?;
    let plaintext = open(&wrap, sealed, aad)?;
    let secret_key = SecretKey::from_raw(plaintext.expose_secret())?;
    let kek = expand(stretched.as_ref(), Some(secret_key.expose()), KEK_INFO)?;
    Ok((secret_key, kek))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::key::expose;
    use crate::{Aad, SymmetricKey, unwrap_key, wrap_key};

    #[test]
    fn hardware_wrap_key_reopens_kek_only_with_same_secret() -> Result<()> {
        let kek = Kek::generate()?;
        let aad = Aad::biometric_kek(&[7; 16]);
        let blob = wrap_key(&derive_hardware_wrap_key(&[1; 256])?, &kek, &aad)?;
        let back: Kek = unwrap_key(&derive_hardware_wrap_key(&[1; 256])?, &blob, &aad)?;
        assert_eq!(expose(&back), expose(&kek));
        let other = derive_hardware_wrap_key(&[2; 256])?;
        assert!(unwrap_key::<Kek>(&other, &blob, &aad).is_err());
        assert_eq!(derive_hardware_wrap_key(&[1; 31]).err(), Some(Error::Kdf));
        Ok(())
    }

    #[test]
    fn kek_bytes_round_trip() -> Result<()> {
        let kek = Kek::generate()?;
        assert_eq!(expose(&Kek::from_bytes(&kek.to_bytes())), expose(&kek));
        Ok(())
    }

    fn kek(password: &str, secret_key: &SecretKey, salt: &Salt) -> Result<Kek> {
        derive_kek(
            &SecretString::from(password),
            secret_key,
            salt,
            &KdfParams::insecure_for_tests(),
        )
    }

    #[test]
    fn same_inputs_give_same_kek() -> Result<()> {
        let (sk, salt) = (SecretKey::generate()?, Salt::generate()?);
        assert_eq!(
            expose(&kek("pw", &sk, &salt)?),
            expose(&kek("pw", &sk, &salt)?)
        );
        Ok(())
    }

    #[test]
    fn each_input_changes_kek() -> Result<()> {
        let (sk, salt) = (SecretKey::generate()?, Salt::generate()?);
        let base = kek("pw", &sk, &salt)?;
        assert_ne!(expose(&base), expose(&kek("pw2", &sk, &salt)?));
        assert_ne!(
            expose(&base),
            expose(&kek("pw", &SecretKey::generate()?, &salt)?)
        );
        assert_ne!(expose(&base), expose(&kek("pw", &sk, &Salt::generate()?)?));
        Ok(())
    }

    #[test]
    fn export_key_differs_from_kek_for_same_password() -> Result<()> {
        let (sk, salt) = (SecretKey::generate()?, Salt::generate()?);
        let params = KdfParams::insecure_for_tests();
        let export = derive_export_key(&SecretString::from("pw"), &salt, &params)?;
        assert_ne!(expose(&export), expose(&kek("pw", &sk, &salt)?));
        Ok(())
    }

    #[test]
    fn only_known_params_are_accepted() {
        assert_eq!(KdfParams::known(64 * 1024, 3, 4), Some(KdfParams::V1));
        assert_eq!(
            KdfParams::known(8, 1, 1),
            Some(KdfParams::insecure_for_tests())
        );
        assert_eq!(KdfParams::known(1 << 30, 3, 4), None);
    }

    #[test]
    fn password_is_nfkc_normalized() -> Result<()> {
        let (sk, salt) = (SecretKey::generate()?, Salt::generate()?);
        let composed = kek("caf\u{e9}", &sk, &salt)?;
        let decomposed = kek("cafe\u{301}", &sk, &salt)?;
        assert_eq!(expose(&composed), expose(&decomposed));
        Ok(())
    }
}
