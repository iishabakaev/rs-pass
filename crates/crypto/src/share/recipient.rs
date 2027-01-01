//! Standalone X-Wing recipient for v2. Both application signers live in
//! [`crate::signature_v2`]. The HPKE vault-key envelope is unchanged.

use std::sync::Arc;

use hpke::{Deserializable, Kem, Serializable, kem::XWing};
use secrecy::{ExposeSecret, ExposeSecretMut, SecretSlice};
use zeroize::ZeroizeOnDrop;

use super::{INFO, SEED_LEN, XWingPrivate, XWingPublic, hpke_aad, hpke_open_key, hpke_seal};
use crate::key::expose;
use crate::{Aad, Error, Kek, Result, SEAL_OVERHEAD, VaultKey, open, rng, seal};

const WRAP_VERSION: u8 = 0x02;

/// A user's X-Wing seed. Only the KEK-wrapped representation is portable.
#[derive(ZeroizeOnDrop)]
pub struct RecipientSecret(SecretSlice<u8>);

impl core::fmt::Debug for RecipientSecret {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("RecipientSecret(..)")
    }
}

impl RecipientSecret {
    /// `0x02 || seal(KEK, X-Wing seed)`.
    pub const WRAPPED_LEN: usize = 1 + SEAL_OVERHEAD + SEED_LEN;

    /// # Errors
    /// [`Error::Rng`] if the OS generator fails.
    pub fn generate() -> Result<Self> {
        let mut seed = SecretSlice::from(vec![0; SEED_LEN]);
        rng::fill(seed.expose_secret_mut())?;
        Ok(Self(seed))
    }

    fn private_key(&self) -> Result<XWingPrivate> {
        XWingPrivate::from_bytes(self.0.expose_secret()).map_err(|_| Error::Format)
    }

    /// # Errors
    /// [`Error::Format`] if the stored seed is unusable.
    pub fn public_key(&self) -> Result<RecipientPublic> {
        let public = XWing::sk_to_pk(&self.private_key()?);
        Ok(RecipientPublic(Arc::new(public)))
    }

    /// Seal the seed for this user with a fresh nonce.
    ///
    /// # Errors
    /// As [`crate::seal`].
    pub fn wrap(&self, kek: &Kek, user_id: &[u8; 16]) -> Result<Vec<u8>> {
        let blob = seal(kek, self.0.expose_secret(), &Aad::recipient_v2(user_id))?;
        Ok([&[WRAP_VERSION][..], &blob].concat())
    }

    /// Compare [`Self::public_key`] with the authenticated recipient before use.
    ///
    /// # Errors
    /// [`Error::Format`] on bad version or length, [`Error::Decrypt`] on
    /// wrong KEK, wrong user or tampering.
    pub fn unwrap(kek: &Kek, blob: &[u8], user_id: &[u8; 16]) -> Result<Self> {
        let [WRAP_VERSION, wrapped @ ..] = blob else {
            return Err(Error::Format);
        };
        if blob.len() != Self::WRAPPED_LEN {
            return Err(Error::Format);
        }
        open(kek, wrapped, &Aad::recipient_v2(user_id)).map(Self)
    }

    /// Open an HPKE vault key from an authenticated header.
    ///
    /// # Errors
    /// [`Error::Format`] on bad framing, [`Error::Decrypt`] on authentication failure.
    pub fn open_vault_key(
        &self,
        blob: &[u8],
        vault_id: &[u8; 16],
        user_id: &[u8; 16],
    ) -> Result<VaultKey> {
        hpke_open_key(
            &self.private_key()?,
            blob,
            INFO,
            &hpke_aad(vault_id, user_id),
        )
    }
}

/// X-Wing public key without a signing key or application version prefix.
#[derive(Clone, PartialEq, Eq)]
pub struct RecipientPublic(Arc<XWingPublic>);

impl core::fmt::Debug for RecipientPublic {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("RecipientPublic(..)")
    }
}

impl RecipientPublic {
    /// # Errors
    /// [`Error::PublicKey`] if the 1216-byte X-Wing encoding is malformed.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        let key = XWingPublic::from_bytes(bytes).map_err(|_| Error::PublicKey)?;
        Ok(Self(Arc::new(key)))
    }

    #[must_use]
    pub fn xwing_bytes(&self) -> Vec<u8> {
        self.0.to_bytes().to_vec()
    }

    /// Seal to this recipient using the existing HPKE vault-key format.
    ///
    /// # Errors
    /// [`Error::Encrypt`] if encapsulation fails.
    ///
    /// # Panics
    /// `hpke` panics if the OS generator fails during encapsulation.
    pub fn seal_vault_key(
        &self,
        key: &VaultKey,
        vault_id: &[u8; 16],
        user_id: &[u8; 16],
    ) -> Result<Vec<u8>> {
        hpke_seal(&self.0, INFO, expose(key), &hpke_aad(vault_id, user_id))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Purpose, SigningKey, SymmetricKey, UserKeyset, signature_v2 as v2};
    use proptest::prelude::*;
    use subtle::ConstantTimeEq;
    use zeroize::Zeroizing;

    const VAULT: [u8; 16] = [7; 16];
    const USER: [u8; 16] = [9; 16];

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(6))]
        #[test]
        fn reopened_recipient_authenticates_the_vault_and_user(
            user in any::<[u8; 16]>(), vault in any::<[u8; 16]>(), pos in 1..1169usize
        ) {
            let recipient = RecipientSecret::generate()?;
            let bytes = recipient.public_key()?.xwing_bytes();
            prop_assert_eq!(bytes.len(), 1216);
            let public = RecipientPublic::from_bytes(&bytes)?;
            let key = VaultKey::generate()?;
            let mut hpke = public.seal_vault_key(&key, &vault, &user)?;
            prop_assert_eq!(hpke.len(), 1169);
            prop_assert_eq!(hpke.first(), Some(&1));

            let kek = Kek::generate()?;
            let wrapped = recipient.wrap(&kek, &user)?;
            prop_assert_eq!(wrapped.len(), 106);
            prop_assert_eq!(wrapped.first(), Some(&2));
            let reopened = RecipientSecret::unwrap(&kek, &wrapped, &user)?;
            prop_assert_eq!(reopened.public_key()?, public);
            let opened = reopened.open_vault_key(&hpke, &vault, &user)?;
            prop_assert!(bool::from(expose(&opened).ct_eq(expose(&key))));

            let mut other = user;
            *other.first_mut().ok_or(Error::Format)? ^= 1;
            prop_assert!(reopened.open_vault_key(&hpke, &vault, &other).is_err());
            let mut other = vault;
            *other.first_mut().ok_or(Error::Format)? ^= 1;
            prop_assert!(reopened.open_vault_key(&hpke, &other, &user).is_err());
            prop_assert!(RecipientSecret::generate()?.open_vault_key(&hpke, &vault, &user).is_err());
            *hpke.get_mut(pos).ok_or(Error::Format)? ^= 1;
            prop_assert!(reopened.open_vault_key(&hpke, &vault, &user).is_err());
        }
    }

    #[test]
    fn recipient_wrap_is_bound_to_the_user_and_separate_from_v1() -> Result<()> {
        let kek = Kek::generate()?;
        let blob = RecipientSecret::generate()?.wrap(&kek, &USER)?;
        let (_, sealed) = blob.split_at(1);
        for bad in [
            sealed.to_vec(),
            [&[1][..], sealed].concat(),
            [&[3][..], sealed].concat(),
            [blob.as_slice(), &[0]].concat(),
            UserKeyset::generate()?.wrap(&kek, &USER)?,
        ] {
            assert!(matches!(
                RecipientSecret::unwrap(&kek, &bad, &USER),
                Err(Error::Format)
            ));
        }
        let mut bad = blob.clone();
        *bad.get_mut(1).ok_or(Error::Format)? = 2;
        assert!(matches!(
            RecipientSecret::unwrap(&kek, &bad, &USER),
            Err(Error::Format)
        ));
        assert!(matches!(
            RecipientSecret::unwrap(&kek, &blob, &VAULT),
            Err(Error::Decrypt)
        ));
        assert!(matches!(
            RecipientSecret::unwrap(&Kek::generate()?, &blob, &USER),
            Err(Error::Decrypt)
        ));
        let mut tampered = blob.clone();
        *tampered.last_mut().ok_or(Error::Format)? ^= 1;
        assert!(matches!(
            RecipientSecret::unwrap(&kek, &tampered, &USER),
            Err(Error::Decrypt)
        ));

        // A v1 device seed is also 32 bytes. Neither direction may accept a changed prefix.
        let old = SigningKey::generate()?.wrap(&kek, &USER)?;
        let relabelled = [&[2][..], &old].concat();
        assert!(matches!(
            RecipientSecret::unwrap(&kek, &relabelled, &USER),
            Err(Error::Decrypt)
        ));
        assert!(matches!(
            SigningKey::unwrap(&kek, sealed, &USER),
            Err(Error::Decrypt)
        ));
        Ok(())
    }

    #[test]
    fn recipient_preserves_the_go_envelope_and_rejects_bad_framing() -> Result<()> {
        let kek = Kek::generate()?;
        let (seed, _) = include_bytes!("xwing-input.bin").split_at(SEED_LEN);
        let aad = Aad::recipient_v2(&USER);
        assert_eq!(
            aad.as_bytes(),
            [b"rs-pass/v2/wrap/recipient".as_slice(), &USER].concat()
        );
        let wrapped = [&[2][..], &seal(&kek, seed, &aad)?].concat();
        let recipient = RecipientSecret::unwrap(&kek, &wrapped, &USER)?;
        let envelope = include_bytes!("go-vault.bin");
        let opened = recipient.open_vault_key(envelope, &VAULT, &USER)?;
        assert!(bool::from(expose(&opened).ct_eq(&[42; 32])));
        let (_, tail) = envelope.split_at(1);
        for bad in [
            tail.to_vec(),
            [&[2][..], tail].concat(),
            [envelope.as_slice(), &[0]].concat(),
        ] {
            assert!(matches!(
                recipient.open_vault_key(&bad, &VAULT, &USER),
                Err(Error::Format)
            ));
        }
        let public = recipient.public_key()?.xwing_bytes();
        let (_, short) = public.split_at(1);
        for bad in [
            short.to_vec(),
            [public.as_slice(), &[0]].concat(),
            vec![0xff; 1216],
        ] {
            assert_eq!(RecipientPublic::from_bytes(&bad), Err(Error::PublicKey));
        }
        Ok(())
    }

    #[test]
    fn vault_header_signature_binds_the_supplied_identity_and_purpose() -> Result<()> {
        let kek = Kek::generate()?;
        let recipient = RecipientSecret::generate()?;
        let owner = v2::SignerId::User(USER);
        let device = v2::SignerId::Device(USER);
        let user_key = v2::SigningKey::generate(owner)?;
        let device_key = v2::SigningKey::generate(device)?;
        let user_pk = user_key.verifying_key();
        let device_pk = device_key.verifying_key();
        let wrapped = user_key.wrap(&kek)?;
        let reopened = v2::SigningKey::unwrap(&kek, &wrapped, owner)?;
        assert_eq!(reopened.verifying_key(), user_pk);
        assert!(v2::SigningKey::unwrap(&kek, &wrapped, device).is_err());
        let body = recipient.wrap(&kek, &USER)?;
        let sig = reopened.sign(Purpose::VaultHeader, &body)?;
        user_pk.verify(owner, Purpose::VaultHeader, &body, &sig)?;
        assert!(
            device_pk
                .verify(device, Purpose::VaultHeader, &body, &sig)
                .is_err()
        );
        assert!(
            user_pk
                .verify(device, Purpose::VaultHeader, &body, &sig)
                .is_err()
        );
        for other in [Purpose::DeviceCert, Purpose::JoinFile, Purpose::Record] {
            assert!(user_pk.verify(owner, other, &body, &sig).is_err());
        }
        // Even a regression must not print the formatted secret in a failing assertion.
        let output = Zeroizing::new(format!("{recipient:?}"));
        assert!(matches!(output.as_str(), "RecipientSecret(..)"));
        for key in [&reopened, &device_key] {
            let output = Zeroizing::new(format!("{key:?}"));
            assert!(matches!(output.as_str(), "signature_v2::SigningKey(..)"));
        }
        Ok(())
    }
}
