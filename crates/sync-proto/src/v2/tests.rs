use minicbor::bytes::{ByteArray, ByteSlice};
use proptest::prelude::*;
use rs_pass_crypto::{
    Aad, IndexKey, ItemKey, Purpose, SymmetricKey, UserKeyset, VaultKey, seal,
    signature_v2::{Signature, SignerId, SigningKey},
    wrap_key,
};
use rs_pass_model::{
    Attachments, DeviceId, Hlc, Item, ItemId, ItemKind, Note, Record, SecretText, Timestamp,
};

use super::{wire::bytes, *};
use crate::{DeviceLabel, ItemState, Stamp, sealed_record};

const OWNER: [u8; 16] = [1; 16];
const VAULT: VaultId = VaultId::from_bytes([2; 16]);
const DEVICE: DeviceId = DeviceId::from_bytes([3; 16]);
const AUTHOR: SignerId = SignerId::Device(*DEVICE.as_bytes());
const EPOCH: u32 = 1;

struct Vault {
    scope: Scope,
    user: SigningKey,
    device: SigningKey,
    certified: CertifiedDevice,
}

fn issue(scope: &Scope, user: &SigningKey, device: &SigningKey, name: &str) -> Result<DeviceCert> {
    DeviceCert::issue(
        scope,
        (OWNER, user),
        DEVICE,
        &device.verifying_key(),
        Timestamp(7),
        DeviceLabel {
            name: Some(name.into()),
            platform: None,
        },
        Some([5; 32]),
    )
}

impl Vault {
    fn new() -> Result<Self> {
        let user = SigningKey::generate(SignerId::User(OWNER))?;
        let device = SigningKey::generate(AUTHOR)?;
        let xwing = UserKeyset::generate()?.public_key()?.xwing_bytes();
        let scope = Scope::genesis(VAULT, OWNER, &xwing, &user.verifying_key())?;
        let cert = issue(&scope, &user, &device, "local")?;
        let certified = cert.verify(&scope, OWNER, &user.verifying_key())?;
        Ok(Self {
            scope,
            user,
            device,
            certified,
        })
    }

    fn sign(&self, record: Record) -> Result<SignedRevision> {
        SignedRevision::sign(&self.scope, EPOCH, &self.certified, &self.device, record)
    }

    fn append(
        &self,
        cursor: &Cursor,
        revision: Option<&VerifiedRevision>,
    ) -> Result<(Vec<u8>, Cursor)> {
        append_frame(
            &self.scope,
            EPOCH,
            &self.certified,
            &self.device,
            cursor,
            revision,
        )
    }

    fn read<'a>(&self, log: &'a [u8], known: Option<&Cursor>) -> Result<LogRead<'a>> {
        read_log(log, &self.scope, EPOCH, &self.certified, known)
    }
}

fn tombstone() -> Record {
    Record {
        id: ItemId::from_bytes([4; 16]),
        vault_id: VAULT,
        hlc: Hlc::new(8, 1),
        device: DEVICE,
        deleted: true,
        item_key: vec![],
        index: vec![],
        secret: vec![],
    }
}

fn encrypted_note(vault: &VaultKey, index: &IndexKey) -> Result<Record> {
    let mut record = tombstone();
    let item = Item {
        id: record.id,
        vault_id: VAULT,
        title: "Synthetic note".into(),
        tags: vec![],
        favorite: false,
        notes: None,
        custom: vec![],
        created: Timestamp(8),
        modified: Timestamp(8),
        kind: ItemKind::Note(Note {
            body: SecretText::from("sample".to_owned()),
        }),
        deleted_at: None,
        attachments: Attachments::default(),
    };
    let state = ItemState::new(
        item,
        Stamp {
            hlc: record.hlc,
            device: DEVICE,
        },
    );
    let revision = sealed_record::record_revision(&record);
    let (v, i) = (VAULT.as_bytes(), record.id.as_bytes());
    let key = ItemKey::generate()?;
    record.deleted = false;
    record.item_key = wrap_key(vault, &key, &Aad::item_key(v, i, &revision))?;
    record.index = seal(
        index,
        &state.item.index_tier().to_cbor()?,
        &Aad::item_index(v, i, &revision),
    )?;
    record.secret = seal(&key, &state.to_cbor()?, &Aad::item_secret(v, i, &revision))?;
    Ok(record)
}

#[test]
fn genesis_pins_the_original_public_keys_and_both_ids() -> Result<()> {
    let owner = SigningKey::generate(SignerId::User(OWNER))?.verifying_key();
    let xwing = UserKeyset::generate()?.public_key()?.xwing_bytes();
    let scope = Scope::genesis(VAULT, OWNER, &xwing, &owner)?;
    let root = Sha256::digest(
        [
            b"\x85\x6frs-pass/v2/root\x50".as_slice(),
            VAULT.as_bytes(),
            b"\x50",
            &OWNER,
            b"\x59\x04\xc0",
            &xwing,
            b"\x59\x07\xc1",
            owner.as_bytes(),
        ]
        .concat(),
    );
    assert_eq!(scope, Scope::from_pin(VAULT, root.into(), 1)?);
    Ok(())
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(8))]
    #[test]
    fn generation_and_epoch_round_trip_independently(
        generation in 1u64..(1 << 63), epoch in 1u32..=u32::MAX,
        wall in 0u64..(1 << 63), counter in any::<u32>()
    ) {
        let fx = Vault::new()?;
        let scope = Scope::from_pin(VAULT, fx.scope.root(), generation)?;
        let cert = issue(&scope, &fx.user, &fx.device, "local")?
            .verify(&scope, OWNER, &fx.user.verifying_key())?;
        let mut record = tombstone();
        record.hlc = Hlc::new(wall, counter);
        let signed = SignedRevision::sign(&scope, epoch, &cert, &fx.device, record.clone())?;
        let wire_scope = (2, VAULT, ByteArray::from(scope.root()), generation);
        let expected = wire::encode((wire_scope, epoch, bytes(&record.to_cbor()?)))?;
        cert.device_key().verify(AUTHOR, Purpose::Record, &expected, signed.signature())?;
        let restored = SignedRevision::from_cbor(&signed.to_cbor()?, &scope, epoch)?
            .verify(&scope, epoch, &cert)?;
        prop_assert_eq!(restored.record(), &record);
        prop_assert_eq!(restored.cert_digest(), cert.packet_digest()?);
    }
}

#[test]
fn stored_revision_and_two_frames_reopen_and_replay_byte_for_byte() -> Result<()> {
    let fx = Vault::new()?;
    let (scope, cert) = (&fx.scope, &fx.certified);
    let saved_cert = cert.to_cbor()?;
    let parsed = DeviceCert::from_cbor(&saved_cert, scope)?;
    let restored = parsed.verify(scope, OWNER, &fx.user.verifying_key())?;
    assert_eq!(
        parsed.packet_digest()?,
        <[u8; 32]>::from(Sha256::digest(&saved_cert))
    );
    assert_eq!(restored.to_cbor()?, saved_cert);
    let (vault, index) = (VaultKey::generate()?, IndexKey::generate()?);
    let signed = fx.sign(encrypted_note(&vault, &index)?)?;
    let row = SignedRevision::from_parts(
        scope,
        EPOCH,
        signed.record().clone(),
        signed.signature().as_bytes(),
    )?
    .verify(scope, EPOCH, &restored)?;
    assert_eq!(row.to_cbor()?, signed.to_cbor()?);
    let (first, start) = fx.append(&Cursor::START, None)?;
    let (second, end) = fx.append(&start, Some(&row))?;
    assert_eq!(start.hash(), <[u8; 32]>::from(Sha256::digest(&first)));
    assert_eq!(end.hash(), <[u8; 32]>::from(Sha256::digest(&second)));
    let log = [b"RSPL\x03".as_slice(), &first, &second].concat();
    let read = fx.read(&log, None)?;
    assert_eq!(read.cursor, end);
    assert_eq!(read.frames.len(), 2);
    let retry = read
        .frames
        .iter()
        .flat_map(Frame::as_bytes)
        .copied()
        .collect::<Vec<_>>();
    assert_eq!(retry, log[5..]);
    let tail = continue_log(&second, scope, EPOCH, &restored, &start)?;
    let revision = tail.frames[0].revision().unwrap();
    assert_eq!(revision.to_cbor()?, signed.to_cbor()?);
    assert_eq!(tail.cursor, end);
    let opened = sealed_record::open_index(revision.record(), [(&vault, &index)].into_iter())?;
    let note = sealed_record::open_state(revision.record(), &opened, [&vault].into_iter())?;
    assert_eq!(note.item.title, "Synthetic note");
    assert!(fx.read(&log, Some(&end))?.frames.is_empty());
    Ok(())
}

#[test]
fn identity_and_scope_are_not_selected_by_the_packet() -> Result<()> {
    let fx = Vault::new()?;
    let scope = &fx.scope;
    let pk = fx.user.verifying_key();
    let cert = &fx.certified;
    let revision = fx.sign(tombstone())?;
    let (first, start) = fx.append(&Cursor::START, None)?;
    let other = SigningKey::generate(SignerId::User(OWNER))?;
    assert!(cert.verify(scope, [0; 16], &pk).is_err());
    assert!(cert.verify(scope, OWNER, &other.verifying_key()).is_err());
    assert!(issue(scope, &fx.user, &fx.user, "same key").is_err());
    for wrong in [
        Scope::from_pin(VAULT, scope.root(), 2)?,
        Scope::from_pin(VAULT, [0; 32], 1)?,
        Scope::from_pin(VaultId::new_random(), scope.root(), 1)?,
    ] {
        assert!(DeviceCert::from_cbor(&cert.to_cbor()?, &wrong).is_err());
        assert!(cert.verify(&wrong, OWNER, &pk).is_err());
        assert!(SignedRevision::from_cbor(&revision.to_cbor()?, &wrong, EPOCH).is_err());
        assert!(revision.clone().verify(&wrong, EPOCH, cert).is_err());
        assert!(continue_log(&first, &wrong, EPOCH, cert, &Cursor::START).is_err());
    }
    assert!(revision.clone().verify(scope, 2, cert).is_err());
    assert!(
        SignedRevision::from_parts(scope, 2, tombstone(), revision.signature().as_bytes())?
            .verify(scope, 2, cert)
            .is_err()
    );
    let changed = issue(scope, &fx.user, &fx.device, "renamed")?.verify(scope, OWNER, &pk)?;
    assert!(continue_log(&first, scope, EPOCH, &changed, &Cursor::START).is_err());
    assert!(continue_log(&[], scope, EPOCH, &changed, &start).is_err());
    let verified = revision.verify(scope, EPOCH, &changed)?;
    assert!(fx.append(&start, Some(&verified)).is_err());
    Ok(())
}

#[test]
fn valid_signatures_under_the_wrong_role_are_refused() -> Result<()> {
    let fx = Vault::new()?;
    let scope = &fx.scope;
    let wrong_owner = SigningKey::generate(SignerId::Device(OWNER))?;
    assert!(issue(scope, &wrong_owner, &fx.device, "wrong role").is_err());
    let cert = fx.certified.to_cbor()?;
    let (body, _) = wire::unpack("test", &cert, MAX_CERT)?;
    let sig = wrong_owner.sign(Purpose::DeviceCert, body)?;
    let wrong = DeviceCert::from_cbor(&wire::packet(body, &sig)?, scope)?;
    assert!(
        wrong
            .verify(scope, OWNER, &wrong_owner.verifying_key())
            .is_err()
    );
    let wrong_id = SigningKey::generate(SignerId::User([9; 16]))?;
    assert!(issue(scope, &wrong_id, &fx.device, "wrong ID").is_err());
    let wrong_role = SignerId::User(*DEVICE.as_bytes());
    let key = SigningKey::generate(wrong_role)?;
    let cert = issue(scope, &fx.user, &key, "wrong role")?.verify(
        scope,
        OWNER,
        &fx.user.verifying_key(),
    )?;
    assert!(SignedRevision::sign(scope, EPOCH, &cert, &key, tombstone()).is_err());
    assert!(append_frame(scope, EPOCH, &cert, &key, &Cursor::START, None).is_err());
    let body = wire::encode((scope, EPOCH, bytes(&tombstone().to_cbor()?)))?;
    let sig = key.sign(Purpose::Record, &body)?;
    key.verifying_key()
        .verify(wrong_role, Purpose::Record, &body, &sig)?;
    let object = SignedRevision::from_cbor(&wire::packet(&body, &sig)?, scope, EPOCH)?;
    assert!(matches!(
        object.verify(scope, EPOCH, &cert),
        Err(Error::Signature)
    ));
    Ok(())
}

fn signed_frame(key: &SigningKey, body: &[u8]) -> Result<Vec<u8>> {
    let len = u32::try_from(body.len()).unwrap().to_le_bytes();
    let sig = key.sign(Purpose::LogFrame, body)?;
    key.verifying_key()
        .verify(AUTHOR, Purpose::LogFrame, body, &sig)?;
    Ok([len.as_slice(), body, sig.as_bytes()].concat())
}

#[test]
fn a_valid_outer_signature_does_not_authorize_an_altered_record() -> Result<()> {
    let fx = Vault::new()?;
    let (first, cursor) = fx.append(&Cursor::START, None)?;
    let original = fx.sign(tombstone())?;
    let mut altered = tombstone();
    altered.hlc = altered.hlc.tick(9);
    let packet =
        SignedRevision::from_parts(&fx.scope, EPOCH, altered, original.signature().as_bytes())?
            .to_cbor()?;
    let body = wire::encode((
        fx.scope,
        DEVICE,
        2,
        ByteArray::from(cursor.hash()),
        6,
        bytes(&packet),
    ))?;
    let second = signed_frame(&fx.device, &body)?;
    let log = [log_header().as_slice(), &first, &second].concat();
    assert!(matches!(fx.read(&log, None), Err(Error::Signature)));
    assert!(matches!(
        continue_log(&second, &fx.scope, EPOCH, &fx.certified, &cursor),
        Err(Error::Signature)
    ));
    Ok(())
}

#[test]
fn missing_tags_and_either_invalid_component_fail_closed() -> Result<()> {
    let fx = Vault::new()?;
    let scope = &fx.scope;
    let packet = fx.sign(tombstone())?.to_cbor()?;
    let (body, sig) = wire::unpack("test", &packet, packet.len())?;
    let without_tag = wire::encode((bytes(body), bytes(&sig[1..])))?;
    assert!(SignedRevision::from_cbor(&without_tag, scope, EPOCH).is_err());
    for pos in [0, 1, Signature::LEN - 32] {
        let mut bad = sig.to_vec();
        bad[pos] ^= 1;
        let malformed = wire::encode((bytes(body), bytes(&bad)))?;
        assert!(
            SignedRevision::from_cbor(&malformed, scope, EPOCH)
                .and_then(|r| r.verify(scope, EPOCH, &fx.certified))
                .is_err()
        );
    }
    let (found, _, record): (WireScope, u32, &ByteSlice) = wire::decode("test", body)?;
    for version in [1, 3] {
        let wrong = (version, found.1, found.2, found.3);
        let altered = wire::encode((wrong, EPOCH, record))?;
        let signed = wire::packet(&altered, &fx.device.sign(Purpose::Record, &altered)?)?;
        assert!(SignedRevision::from_cbor(&signed, scope, EPOCH).is_err());
    }
    let cert = fx.certified.to_cbor()?;
    let (body, sig) = wire::unpack("test", &cert, MAX_CERT)?;
    let key = fx.certified.device_key().as_bytes();
    let start = body
        .windows(key.len())
        .position(|candidate| candidate == key)
        .unwrap();
    let mut altered = body.to_vec();
    altered[start] = 1;
    let malformed = wire::encode((bytes(&altered), bytes(sig)))?;
    assert!(DeviceCert::from_cbor(&malformed, scope).is_err());
    Ok(())
}

#[test]
fn signed_noncanonical_and_trailing_cbor_are_refused_at_each_layer() -> Result<()> {
    let fx = Vault::new()?;
    let scope = &fx.scope;
    let cert = fx.certified.to_cbor()?;
    assert!(DeviceCert::from_cbor(&[cert.as_slice(), &[0]].concat(), scope).is_err());
    let clean = fx.sign(tombstone())?.to_cbor()?;
    let wide_pair = [&[0x98, 2][..], &clean[1..]].concat();
    let wide_count = [&[0xb8, 8][..], &tombstone().to_cbor()?[1..]].concat();
    let extra_record_byte = [tombstone().to_cbor()?, vec![0]].concat();
    let mut duplicate_key = tombstone().to_cbor()?;
    duplicate_key[1] = 1;
    for malformed in [wide_count, extra_record_byte, duplicate_key] {
        let body = wire::encode((scope, EPOCH, bytes(&malformed)))?;
        let signed = wire::packet(&body, &fx.device.sign(Purpose::Record, &body)?)?;
        assert!(SignedRevision::from_cbor(&signed, scope, EPOCH).is_err());
    }
    let (body, _) = wire::unpack("test", &clean, clean.len())?;
    let extra = [body, &[0]].concat();
    let trailing_body = wire::packet(&extra, &fx.device.sign(Purpose::Record, &extra)?)?;
    for malformed in [wide_pair, trailing_body, [clean, vec![0]].concat()] {
        assert!(SignedRevision::from_cbor(&malformed, scope, EPOCH).is_err());
    }
    let frame = wire::encode((scope, DEVICE, 1, ByteArray::from([0; 32]), 5, bytes(&cert)))?;
    let wide_frame = [&[0x98, 6][..], &frame[1..]].concat();
    let log = [
        log_header().to_vec(),
        signed_frame(&fx.device, &wide_frame)?,
    ]
    .concat();
    assert!(fx.read(&log, None).is_err());
    Ok(())
}

#[test]
fn stream_version_position_and_whole_frame_are_mandatory() -> Result<()> {
    let fx = Vault::new()?;
    let revision = fx
        .sign(tombstone())?
        .verify(&fx.scope, EPOCH, &fx.certified)?;
    let (first, start) = fx.append(&Cursor::START, None)?;
    let (second, end) = fx.append(&start, Some(&revision))?;
    let log = [log_header().as_slice(), &first, &second].concat();
    assert!(fx.append(&Cursor::START, Some(&revision)).is_err());
    assert!(fx.append(&start, None).is_err());
    for version in [1, 2, 4] {
        let mut changed = log.clone();
        changed[4] = version;
        assert!(fx.read(&changed, None).is_err());
    }
    let legacy = rs_pass_crypto::SigningKey::generate()?;
    assert!(matches!(
        crate::read_log(&log, &legacy.verifying_key(), VAULT, DEVICE, None),
        Err(Error::NewerFormat("log"))
    ));
    let prefix = [log_header().as_slice(), &first].concat();
    assert!(matches!(fx.read(&prefix, Some(&end)), Err(Error::Rollback)));
    let mut other = tombstone();
    other.id = ItemId::new_random();
    let other = fx.sign(other)?.verify(&fx.scope, EPOCH, &fx.certified)?;
    let (_, fork) = fx.append(&start, Some(&other))?;
    assert!(matches!(fx.read(&log, Some(&fork)), Err(Error::Fork)));
    let mut bad_signature = log.clone();
    bad_signature[log.len() - Signature::LEN + 1] ^= 1;
    let mut missing_tag = log.clone();
    missing_tag.remove(log.len() - Signature::LEN);
    for invalid in [
        bad_signature,
        missing_tag,
        [log, vec![0]].concat(),
        [prefix, first].concat(),
    ] {
        assert!(fx.read(&invalid, None).is_err());
    }
    for tail in [&second[..second.len() - 1], &second[..3], b"RSPL\x03"] {
        assert!(continue_log(tail, &fx.scope, EPOCH, &fx.certified, &start).is_err());
    }
    assert!(continue_log(&second, &fx.scope, EPOCH, &fx.certified, &end).is_err());
    Ok(())
}

#[test]
fn record_limits_apply_before_signing_and_at_the_wire_boundary() -> Result<()> {
    let fx = Vault::new()?;
    let mut record = tombstone();
    record.item_key.push(1);
    assert!(fx.sign(record.clone()).is_err());
    record.deleted = false;
    record.index.push(2);
    record.secret = vec![3; MAX_RECORD];
    let overhead = minicbor::len(&record) - MAX_RECORD;
    record.secret.truncate(MAX_RECORD - overhead);
    assert_eq!(minicbor::len(&record), MAX_RECORD);
    let revision = fx
        .sign(record.clone())?
        .verify(&fx.scope, EPOCH, &fx.certified)?;
    let (_, start) = fx.append(&Cursor::START, None)?;
    let (frame, end) = fx.append(&start, Some(&revision))?;
    let tail = continue_log(&frame, &fx.scope, EPOCH, &fx.certified, &start)?;
    assert_eq!(tail.cursor, end);
    drop((frame, revision));
    record.secret.push(4);
    assert!(fx.sign(record.clone()).is_err());
    let too_large = wire::encode((fx.scope, EPOCH, bytes(&record.to_cbor()?)))?;
    let packet = wire::packet(&too_large, &fx.device.sign(Purpose::Record, &too_large)?)?;
    assert!(SignedRevision::from_cbor(&packet, &fx.scope, EPOCH).is_err());
    let oversize = (16_u32 * 1024 * 1024 + 1).to_le_bytes();
    let read = |tail| continue_log(tail, &fx.scope, EPOCH, &fx.certified, &start);
    assert!(
        matches!(read(&oversize), Err(Error::Format { reason, .. }) if reason.contains("16 MiB"))
    );
    assert!(
        matches!(read(&vec![0; 32 * 1024 * 1024 + 1]), Err(Error::Format { reason, .. }) if reason.contains("32 MiB"))
    );
    Ok(())
}

#[test]
fn certificate_size_and_storage_ranges_are_checked_before_use() -> Result<()> {
    let fx = Vault::new()?;
    let cert = |n| issue(&fx.scope, &fx.user, &fx.device, &"x".repeat(n));
    let limit = MAX_CERT - cert(300)?.to_cbor()?.len() + 300;
    let mut exact = cert(limit)?.to_cbor()?;
    assert_eq!(exact.len(), MAX_CERT);
    DeviceCert::from_cbor(&exact, &fx.scope)?.verify(&fx.scope, OWNER, &fx.user.verifying_key())?;
    exact.push(0);
    assert!(DeviceCert::from_cbor(&exact, &fx.scope).is_err());
    assert!(cert(limit + 1).is_err());
    assert!(Scope::from_pin(VAULT, fx.scope.root(), 0).is_err());
    assert!(Scope::from_pin(VAULT, fx.scope.root(), 1 << 63).is_err());
    assert!(Scope::genesis(VAULT, OWNER, &[0; 1215], &fx.user.verifying_key()).is_err());
    assert!(SignedRevision::sign(&fx.scope, 0, &fx.certified, &fx.device, tombstone()).is_err());
    let mut wrong = tombstone();
    wrong.device = DeviceId::new_random();
    assert!(fx.sign(wrong).is_err());
    wrong = tombstone();
    wrong.vault_id = VaultId::new_random();
    assert!(fx.sign(wrong).is_err());
    wrong = tombstone();
    wrong.hlc = Hlc::new(1 << 63, 0);
    assert!(fx.sign(wrong).is_err());
    Ok(())
}
