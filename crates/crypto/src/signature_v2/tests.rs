use super::*;
use crate::{SymmetricKey, UserKeyset};
use proptest::prelude::*;
use sha2::Sha256;

const DEVICE: SignerId = SignerId::Device([7; 16]);
const USER: SignerId = SignerId::User([7; 16]);

// RFC 10073 Appendix E, id-MLDSA65-Ed25519-SHA512. The binary fixture is the
// decoded sWithContext field. Use the published sk to check key encoding too.
#[test]
fn rfc10073_signature_and_application_framing_match_reference() -> Result<()> {
    let seeds = Zeroizing::new([
        0x23, 0xa5, 0x78, 0x20, 0x52, 0x89, 0x55, 0x5e, 0x65, 0xdd, 0xf5, 0x67, 0x60, 0x1c, 0xb4,
        0x71, 0x5f, 0xb5, 0x93, 0xa7, 0x79, 0x6a, 0x8f, 0x71, 0xd6, 0x68, 0xc3, 0xbc, 0xa8, 0x76,
        0xd9, 0x37, 0x60, 0xe9, 0x74, 0x1f, 0x5f, 0xb8, 0xa6, 0x8b, 0x3c, 0x49, 0x0b, 0x93, 0xe4,
        0xaa, 0x0e, 0x5d, 0x82, 0x20, 0x6e, 0xf3, 0xb8, 0xe2, 0x24, 0x2e, 0x1b, 0xcf, 0x47, 0x29,
        0xf2, 0xe1, 0x46, 0xaa,
    ]);
    let key = SigningKey::from_seeds(DEVICE, seeds.as_ref())?;
    let public = VerifyingKey::from_bytes(key.verifying_key().as_bytes())?;
    let [_, raw @ ..] = public.as_bytes();
    assert_eq!(
        Sha256::digest(raw).as_slice(),
        &[
            0x10, 0x77, 0x59, 0x11, 0xb6, 0xc3, 0xc2, 0xdb, 0xf3, 0xc9, 0x84, 0x85, 0xbe, 0x51,
            0xc5, 0xcc, 0x2c, 0x1b, 0x9c, 0xa5, 0xd2, 0x04, 0x7a, 0x7f, 0xae, 0xda, 0xb1, 0xd6,
            0xcd, 0x57, 0x3c, 0x27
        ]
    );
    let signature: &[u8; 3373] = include_bytes!("rfc10073-s-with-context.bin");
    let signature = Signature::from_bytes(&[&[VERSION][..], signature].concat())?;
    let message = representative(
        b"The lethargic, colorless dog sat beneath the energetic, stationary fox.",
        &[b"The quick brown fox jumps over the lazy dog."],
    )?;
    public.verify_representative(&message, &signature)?;
    assert_eq!(
        public.verify(
            DEVICE,
            Purpose::Record,
            b"The quick brown fox jumps over the lazy dog.",
            &signature
        ),
        Err(Error::Signature)
    );

    // Independently framed from the RFC public key with Perl Digest::SHA.
    let application = public.message(DEVICE, Purpose::Record, b"record")?;
    assert_eq!(
        Sha256::digest(application.as_slice()).as_slice(),
        &[
            0x89, 0xef, 0xd8, 0x4e, 0x20, 0xcd, 0xf4, 0x82, 0x4e, 0x5b, 0x6a, 0x04, 0xcc, 0x67,
            0xc1, 0x4c, 0x37, 0x59, 0x46, 0x0a, 0x80, 0x83, 0xde, 0x54, 0x86, 0xa9, 0x5e, 0xc5,
            0xdd, 0xdb, 0xde, 0xf2
        ]
    );
    Ok(())
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(8))]
    #[test]
    fn only_the_same_identity_purpose_and_payload_verify(
        bytes in prop::collection::vec(any::<u8>(), 0..1024)
    ) {
        let key = SigningKey::generate(DEVICE)?;
        let signed = key.sign(Purpose::Record, &bytes)?;
        let public = VerifyingKey::from_bytes(key.verifying_key().as_bytes())?;
        let sig = Signature::from_bytes(signed.as_bytes())?;
        prop_assert_eq!(&sig, &signed);
        public.verify(DEVICE, Purpose::Record, &bytes, &sig)?;
        let changed = [bytes.as_slice(), &[0]].concat();
        for (id, purpose, payload) in [
            (USER, Purpose::Record, &bytes),
            (SignerId::Device([8; 16]), Purpose::Record, &bytes),
            (DEVICE, Purpose::LogFrame, &bytes),
            (DEVICE, Purpose::Record, &changed),
        ] {
            prop_assert_eq!(public.verify(id, purpose, payload, &sig), Err(Error::Signature));
        }
    }
}

#[test]
fn each_half_is_required_and_both_bind_the_entire_key_pair() -> Result<()> {
    let one = SigningKey::generate(DEVICE)?;
    let two = SigningKey::generate(DEVICE)?;
    let msg = b"record";
    let sig = one.sign(Purpose::Record, msg)?;
    let other = two.sign(Purpose::Record, msg)?;
    let first = one.verifying_key();
    let second = two.verifying_key();
    let (ml_key, ed_key) = first.as_bytes().split_at(1 + ML_PUBLIC_LEN);
    let (ml_other, ed_other) = second.as_bytes().split_at(1 + ML_PUBLIC_LEN);
    let (a, b) = sig.as_bytes().split_at(1 + ML_SIGNATURE_LEN);
    let (c, d) = other.as_bytes().split_at(1 + ML_SIGNATURE_LEN);
    let mixed = Signature::from_bytes(&[a, d].concat())?;
    let reverse = Signature::from_bytes(&[c, b].concat())?;
    let mixed_key = VerifyingKey::from_bytes(&[ml_key, ed_other].concat())?;
    let reverse_key = VerifyingKey::from_bytes(&[ml_other, ed_key].concat())?;

    for (key, signature) in [
        (&second, &sig),
        (&first, &mixed),
        (&first, &reverse),
        (&mixed_key, &sig),
        (&reverse_key, &sig),
        (&mixed_key, &mixed),
        (&reverse_key, &reverse),
    ] {
        assert_eq!(
            key.verify(DEVICE, Purpose::Record, msg, signature),
            Err(Error::Signature)
        );
    }
    Ok(())
}

#[test]
fn version_missing_components_and_trailing_bytes_are_rejected() -> Result<()> {
    let key = SigningKey::generate(DEVICE)?;
    let public = key.verifying_key();
    let sig = key.sign(Purpose::Record, b"record")?;
    for bad in malformed_fields(public.as_bytes(), ML_PUBLIC_LEN) {
        assert!(VerifyingKey::from_bytes(&bad).is_err());
    }
    for bad in malformed_fields(sig.as_bytes(), ML_SIGNATURE_LEN) {
        assert!(Signature::from_bytes(&bad).is_err());
    }
    Ok(())
}

fn malformed_fields(bytes: &[u8], ml_len: usize) -> Vec<Vec<u8>> {
    let (first, last) = bytes.split_at(1 + ml_len);
    let (_, raw) = bytes.split_at(1);
    vec![
        Vec::new(),
        raw.to_vec(),
        [&[1][..], raw].concat(),
        [&[255][..], raw].concat(),
        [&[VERSION][..], last].concat(),
        first.to_vec(),
        [&[VERSION][..], &vec![0; ml_len], last].concat(),
        [first, &vec![0; last.len()]].concat(),
        [bytes, &[0]].concat(),
    ]
}

#[test]
fn malformed_ml_hints_and_noncanonical_ed_fields_fail_during_parse() -> Result<()> {
    let key = SigningKey::generate(USER)?;
    let signed = key.sign(Purpose::DeviceCert, b"device")?;
    let mut bytes = signed.as_bytes().to_vec();
    let (ml, _) = bytes.split_at_mut(1 + ML_SIGNATURE_LEN);
    *ml.last_mut().ok_or(Error::Format)? = 255;
    assert_eq!(Signature::from_bytes(&bytes), Err(Error::Signature));

    let mut bytes = signed.as_bytes().to_vec();
    *bytes.last_mut().ok_or(Error::Format)? = 255;
    assert_eq!(Signature::from_bytes(&bytes), Err(Error::Signature));

    let mut bytes = key.verifying_key().as_bytes().to_vec();
    let (_, ed) = bytes.split_at_mut(1 + ML_PUBLIC_LEN);
    ed.fill(255);
    assert_eq!(VerifyingKey::from_bytes(&bytes), Err(Error::PublicKey));
    Ok(())
}

#[test]
fn dedicated_wrap_restores_both_keys_only_for_the_original_identity() -> Result<()> {
    let key = SigningKey::generate(DEVICE)?;
    let kek = Kek::generate()?;
    let mut blob = key.wrap(&kek)?;
    assert_eq!(blob.len(), SigningKey::WRAPPED_LEN);
    let reopened = SigningKey::unwrap(&kek, &blob, DEVICE)?;
    assert_eq!(reopened.verifying_key(), key.verifying_key());
    let signature = reopened.sign(Purpose::Challenge, b"challenge")?;
    key.verifying_key()
        .verify(DEVICE, Purpose::Challenge, b"challenge", &signature)?;
    for wrong in [USER, SignerId::Share([7; 16]), SignerId::Device([8; 16])] {
        assert!(matches!(
            SigningKey::unwrap(&kek, &blob, wrong),
            Err(Error::Decrypt)
        ));
    }
    assert!(matches!(
        SigningKey::unwrap(&Kek::generate()?, &blob, DEVICE),
        Err(Error::Decrypt)
    ));
    assert!(matches!(
        SigningKey::unwrap(&kek, &[blob.as_slice(), &[0]].concat(), DEVICE),
        Err(Error::Format)
    ));
    *blob.last_mut().ok_or(Error::Format)? ^= 1;
    assert!(matches!(
        SigningKey::unwrap(&kek, &blob, DEVICE),
        Err(Error::Decrypt)
    ));
    *blob.first_mut().ok_or(Error::Format)? = 1;
    assert!(matches!(
        SigningKey::unwrap(&kek, &blob, DEVICE),
        Err(Error::Format)
    ));
    Ok(())
}

#[test]
fn legacy_record_and_seed_formats_stay_separate() -> Result<()> {
    // OpenSSL Ed25519 over "rs-pass/v1/sig/record\0legacy", seed [0x5a; 32].
    let legacy = crate::SigningKey::from_transport_seed(&Zeroizing::new([0x5a; 32]));
    let signature = crate::Signature::from_bytes(&[
        0x6d, 0x0c, 0x1c, 0x89, 0x50, 0x97, 0xbb, 0x6e, 0xdb, 0x27, 0xc0, 0x8a, 0x9e, 0x72, 0xa4,
        0x72, 0xbb, 0x66, 0xf6, 0xb6, 0x72, 0x0e, 0x81, 0xf9, 0x6c, 0x17, 0xd2, 0x3e, 0x35, 0x4a,
        0x50, 0xb3, 0x6d, 0x0e, 0x35, 0xa3, 0x33, 0x67, 0x52, 0x6e, 0x77, 0xd6, 0xba, 0x06, 0x4d,
        0x98, 0x57, 0x48, 0xe0, 0x49, 0xb4, 0xdc, 0xd4, 0x60, 0xf4, 0xbd, 0xeb, 0xb2, 0xdb, 0x9e,
        0xd8, 0x09, 0x12, 0x06,
    ]);
    legacy
        .verifying_key()
        .verify(Purpose::Record, b"legacy", &signature)?;
    assert_eq!(legacy.sign(Purpose::Record, b"legacy"), signature);
    assert!(Signature::from_bytes(&signature.to_bytes()).is_err());
    assert!(VerifyingKey::from_bytes(&legacy.verifying_key().to_bytes()).is_err());

    let key = SigningKey::generate(DEVICE)?;
    let signed = key.sign(Purpose::Record, b"legacy")?;
    let (_, ed_signature) = signed.as_bytes().split_at(1 + ML_SIGNATURE_LEN);
    let stripped =
        crate::Signature::from_bytes(ed_signature.try_into().map_err(|_| Error::Format)?);
    let public = crate::VerifyingKey::from_bytes(key.ed.verifying_key().as_bytes())?;
    assert_eq!(
        public.verify(Purpose::Record, b"legacy", &stripped),
        Err(Error::Signature)
    );

    let kek = Kek::generate()?;
    let device = legacy.wrap(&kek, &[7; 16])?;
    assert!(SigningKey::unwrap(&kek, &device, DEVICE).is_err());
    let user = UserKeyset::generate()?;
    let old = user.wrap(&kek, &[7; 16])?;
    let relabelled = [&[VERSION][..], &old].concat();
    assert!(matches!(
        SigningKey::unwrap(&kek, &relabelled, USER),
        Err(Error::Decrypt)
    ));
    let new = SigningKey::generate(USER)?.wrap(&kek)?;
    let (_, stripped) = new.split_at(1);
    assert!(UserKeyset::unwrap(&kek, stripped, &[7; 16]).is_err());
    Ok(())
}
