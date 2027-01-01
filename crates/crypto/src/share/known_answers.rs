use super::*;
use base32ct::{Base32Unpadded, Encoding};
use core::convert::Infallible;
use hpke::rand_core::{TryCryptoRng, TryRng};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

// SHAKE128("", 96) = seed || eseed for the first vector in Appendix C of
// https://www.ietf.org/archive/id/draft-connolly-cfrg-xwing-kem-11.txt
const INPUT: &[u8; 96] = include_bytes!("xwing-input.bin");

fn recipient() -> Result<UserKeyset> {
    let mut seeds = Zeroizing::new([0; 64]);
    let (xwing, _) = seeds.split_at_mut(32);
    let (seed, _) = INPUT.split_at(32);
    xwing.copy_from_slice(seed);
    UserKeyset::from_seeds(&seeds)
}

// Replay only the public encapsulation coins required by hpke's RNG interface.
struct Coins<'a>(&'a [u8]);

impl TryCryptoRng for Coins<'_> {}

impl TryRng for Coins<'_> {
    type Error = Infallible;

    fn try_next_u32(&mut self) -> core::result::Result<u32, Infallible> {
        let mut bytes = [0; 4];
        self.try_fill_bytes(&mut bytes)?;
        Ok(u32::from_le_bytes(bytes))
    }

    fn try_next_u64(&mut self) -> core::result::Result<u64, Infallible> {
        hpke::rand_core::utils::next_u64_via_u32(self)
    }

    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> core::result::Result<(), Infallible> {
        let (bytes, rest) = self.0.split_at(dst.len());
        dst.copy_from_slice(bytes);
        self.0 = rest;
        Ok(())
    }
}

// Hash the decoded pk, ct and ss fields independently of the Rust implementation.
fn digest(bytes: &[u8]) -> String {
    Base32Unpadded::encode_string(&Sha256::digest(bytes))
}

#[test]
fn imported_seed_matches_xwing_draft_11() -> Result<()> {
    let member = recipient()?;
    let public = member.public_key()?;
    assert_eq!(
        digest(&public.xwing_bytes()),
        "f2aw33v425wfzagqzuwrordyq4lfr2hc75blzhkknzegg4xik25q"
    );
    let (_, eseed) = INPUT.split_at(32);
    let mut coins = Coins(eseed);
    let (secret, enc) =
        XWing::encap_with_rng(&public.xwing, None, &mut coins).map_err(|_| Error::Encrypt)?;
    assert_eq!(coins.0, []);
    assert_eq!(
        digest(&enc.to_bytes()),
        "c7gvgllfpzcmrf6kmwb6ksffijh4oc7vj6mvcwsnfphzty2gt4zq"
    );
    let expected = "4dlwcsukce7xg3c6trrozi2pbj4rilqgomgcasbvfp7gubzdcu2a";
    assert_eq!(digest(&secret.0), expected);
    let opened = XWing::decap(&member.xwing_private()?, None, &enc).map_err(|_| Error::Decrypt)?;
    assert_eq!(digest(&opened.0), expected);
    Ok(())
}

// Go 1.27.5 crypto/hpke fixtures: docs/tech/post-quantum.md § Hybrid compatibility evidence.
#[test]
fn opens_go_hpke_vault_envelope() -> Result<()> {
    let envelope: &[u8; 1169] = include_bytes!("go-vault.bin");
    let key = open_vault_key(&recipient()?, envelope, &[7; 16], &[9; 16])?;
    assert!(bool::from(expose(&key).ct_eq(&[42; 32])));
    Ok(())
}

#[test]
fn go_file_and_emergency_envelopes_use_distinct_purposes_with_identical_aad() -> Result<()> {
    let member = recipient()?;
    let id = [6; 16];
    let file: &[u8; 1169] = include_bytes!("go-file.bin");
    let emergency: &[u8; 1169] = include_bytes!("go-emergency.bin");
    let file_key = open_data_key(&member, file, &id)?;
    let emergency_key = open_emergency_key(&member, emergency, &id)?;
    assert!(bool::from(expose(&file_key).ct_eq(&[43; 32])));
    assert!(bool::from(expose(&emergency_key).ct_eq(&[44; 32])));
    assert!(matches!(
        open_emergency_key(&member, file, &id),
        Err(Error::Decrypt)
    ));
    Ok(())
}

#[test]
fn opens_go_hpke_activity_envelope() -> Result<()> {
    let envelope: &[u8; 1169] = include_bytes!("go-activity.bin");
    let key = open_activity_key(&recipient()?, envelope, &[7; 16], &[8; 16], &[9; 16])?;
    assert!(bool::from(expose(&key).ct_eq(&[45; 32])));
    Ok(())
}
