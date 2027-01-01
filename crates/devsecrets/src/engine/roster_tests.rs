use std::cell::Cell;

use rs_pass_crypto::{Kek, UserKeyset, VaultKey, open_data_key, unwrap_key, wrap_key};
use rs_pass_model::VaultId;

use super::*;

struct Ring<K = VaultKey> {
    vault: VaultId,
    vault_key: K,
    user: UserKeyset,
    resolved: Cell<usize>,
}

impl Ring {
    fn new() -> Result<Self> {
        Ok(Self {
            vault: VaultId::new_random(),
            vault_key: VaultKey::generate()?,
            user: UserKeyset::generate()?,
            resolved: Cell::new(0),
        })
    }

    fn roster(&self) -> Result<Recipients> {
        Ok(Recipients {
            vault: true,
            users: vec![self.user.public_key()?],
        })
    }
}

impl<K: SymmetricKey> KeyRing for Ring<K> {
    fn vault_id(&self) -> Option<VaultId> {
        Some(self.vault)
    }

    fn wrap_for_vault(&self, key: &DataKey, file_id: &[u8; 16]) -> Result<(VaultId, u32, Vec<u8>)> {
        Ok((
            self.vault,
            1,
            wrap_key(
                &self.vault_key,
                key,
                &Aad::data_key_vault(self.vault.as_bytes(), file_id),
            )?,
        ))
    }

    fn unwrap_from_vault(
        &self,
        vault: VaultId,
        epoch: u32,
        blob: &[u8],
        file_id: &[u8; 16],
    ) -> Result<DataKey> {
        if vault != self.vault || epoch != 1 {
            return Err(Error::NoRecipient);
        }
        Ok(unwrap_key(
            &self.vault_key,
            blob,
            &Aad::data_key_vault(vault.as_bytes(), file_id),
        )?)
    }

    fn user(&self) -> Option<UserPublicKey> {
        self.user.public_key().ok()
    }

    fn open_for_user(&self, blob: &[u8], file_id: &[u8; 16]) -> Result<DataKey> {
        Ok(open_data_key(&self.user, blob, file_id)?)
    }

    fn resolve(&self, _: &str) -> Result<Zeroizing<String>> {
        self.resolved.set(self.resolved.get() + 1);
        Ok(Zeroizing::new("resolved-private".to_owned()))
    }
}

fn meta_of(bytes: &[u8], format: Format) -> Result<Meta> {
    let doc = parse(format, bytes)?;
    Meta::from_text(format, &doc.meta().expect("encrypted metadata"))
}

fn with_meta(bytes: &[u8], format: Format, meta: &Meta) -> Result<Vec<u8>> {
    let mut doc = parse(format, bytes)?;
    doc.set_meta(Some(meta.to_text()));
    doc.to_bytes()
}

fn as_legacy(bytes: &[u8], format: Format, ring: &dyn KeyRing) -> Result<Vec<u8>> {
    let opened = open_file(bytes, format, ring)?;
    let texts: Vec<_> = opened
        .values
        .iter()
        .map(|(path, text, _)| (path.clone(), text.clone()))
        .collect();
    let mut meta = opened.meta;
    meta.version = 1;
    meta.mac = seal(
        &opened.key,
        &digest(&texts),
        &Aad::dev_digest(&meta.file_id),
    )?;
    with_meta(bytes, format, &meta)
}

fn mutate(meta: &Meta, action: impl FnOnce(&mut Meta)) -> Meta {
    let mut changed = meta.clone();
    action(&mut changed);
    changed
}

#[test]
fn untrusted_v2_roster_changes_never_release_values_or_resolve_references() -> Result<()> {
    let ring = Ring::new()?;
    let foreign = UserKeyset::generate()?.public_key()?;
    let source = encrypt(
        br#"{"secret":"private","ref":"rs-pass://-/item/password"}"#,
        Format::Json,
        &ring.roster()?,
        &ring,
    )?;
    let meta = meta_of(&source, Format::Json)?;
    assert_eq!(meta.version, 2);
    let appended = Recipient {
        kind: USER,
        vault: None,
        epoch: None,
        user: Some(user_bytes(&foreign)),
        wrapped: vec![0],
    };
    let changes = [
        (
            "append bogus wrap",
            mutate(&meta, |m| m.recipients.push(appended)),
        ),
        ("remove user", mutate(&meta, |m| m.recipients.truncate(1))),
        ("reorder", mutate(&meta, |m| m.recipients.reverse())),
        (
            "user public key",
            mutate(&meta, |m| m.recipients[1].user = Some(user_bytes(&foreign))),
        ),
        (
            "vault id",
            mutate(&meta, |m| {
                m.recipients[0].vault = Some(VaultId::new_random());
            }),
        ),
        (
            "vault epoch",
            mutate(&meta, |m| m.recipients[0].epoch = Some(2)),
        ),
        (
            "vault wrap",
            mutate(&meta, |m| m.recipients[0].wrapped[0] ^= 1),
        ),
        (
            "user wrap",
            mutate(&meta, |m| m.recipients[1].wrapped[0] ^= 1),
        ),
        (
            "hidden user",
            mutate(&meta, |m| m.recipients[0].user = Some(user_bytes(&foreign))),
        ),
        (
            "duplicate vault",
            mutate(&meta, |m| m.recipients.push(m.recipients[0].clone())),
        ),
        (
            "duplicate user",
            mutate(&meta, |m| m.recipients.push(m.recipients[1].clone())),
        ),
        ("empty roster", mutate(&meta, |m| m.recipients.clear())),
        ("unknown kind", mutate(&meta, |m| m.recipients[1].kind = 2)),
    ];
    for (name, changed) in changes {
        let forged = with_meta(&source, Format::Json, &changed)?;
        assert!(
            decrypt(&forged, Format::Json, &ring, true).is_err(),
            "{name}"
        );
        assert_eq!(ring.resolved.get(), 0, "{name}");
        assert!(rotate(&forged, Format::Json, &ring).is_err(), "{name}");
    }
    let plain = decrypt(&source, Format::Json, &ring, true)?;
    assert_eq!(ring.resolved.get(), 1);
    assert!(String::from_utf8_lossy(&plain).contains("resolved-private"));
    Ok(())
}

#[test]
fn v2_version_downgrade_and_same_path_format_conversion_fail_integrity() -> Result<()> {
    let ring = Ring::new()?;
    let source = encrypt(
        br#"{"secret":"private"}"#,
        Format::Json,
        &ring.roster()?,
        &ring,
    )?;
    let meta = meta_of(&source, Format::Json)?;
    let downgraded = with_meta(&source, Format::Json, &mutate(&meta, |m| m.version = 1))?;
    assert!(matches!(
        decrypt(&downgraded, Format::Json, &ring, false),
        Err(Error::Integrity)
    ));

    let json: serde_json::Value = serde_json::from_slice(&source).expect("encrypted json");
    let converted = format!(
        "secret: {}\nrs_pass: {}\n",
        json["secret"].as_str().expect("token"),
        meta.to_text()
    );
    assert!(matches!(
        decrypt(converted.as_bytes(), Format::Yaml, &ring, false),
        Err(Error::Integrity)
    ));
    Ok(())
}

#[test]
fn legacy_reads_and_edits_remain_legacy_until_a_complete_trusted_roster_is_supplied() -> Result<()>
{
    let ring = Ring::new()?;
    let approved = Ring::new()?;
    let unapproved = Ring::new()?;
    let plain = br#"{"change":"before","keep":"private","ref":"rs-pass://-/item/password"}"#;
    let source = encrypt(plain, Format::Json, &ring.roster()?, &ring)?;
    let legacy = as_legacy(&source, Format::Json, &ring)?;
    let old = open_file(&legacy, Format::Json, &ring)?;
    let mut appended = old.meta.clone();
    appended.recipients.push(Recipient {
        kind: USER,
        vault: None,
        epoch: None,
        user: Some(user_bytes(&unapproved.user.public_key()?)),
        wrapped: vec![0],
    });
    let legacy = with_meta(&legacy, Format::Json, &appended)?;
    assert!(decrypt(&legacy, Format::Json, &ring, false).is_ok());
    assert!(matches!(
        rotate(&legacy, Format::Json, &ring),
        Err(Error::UnauthenticatedRecipients)
    ));
    assert!(matches!(
        update_keys(&legacy, Format::Json, &[], &[], &ring),
        Err(Error::UnauthenticatedRecipients)
    ));

    let edited_plain = br#"{"change":"after","keep":"private","ref":"rs-pass://-/item/password"}"#;
    let edited = reencrypt(&legacy, edited_plain, Format::Json, &ring)?;
    let edited_meta = meta_of(&edited, Format::Json)?;
    assert_eq!(edited_meta.version, 1);
    assert_eq!(edited_meta.recipients.len(), appended.recipients.len());
    assert_eq!(
        edited_meta
            .recipients
            .last()
            .expect("appended user")
            .wrapped,
        [0]
    );
    let before: serde_json::Value = serde_json::from_slice(&legacy).expect("legacy json");
    let after: serde_json::Value = serde_json::from_slice(&edited).expect("edited json");
    assert_eq!(before["keep"], after["keep"]);
    assert_ne!(before["change"], after["change"]);
    assert!(matches!(
        rotate(&edited, Format::Json, &ring),
        Err(Error::UnauthenticatedRecipients)
    ));

    let trusted = Recipients {
        vault: false,
        users: vec![approved.user.public_key()?],
    };
    let migrated = rotate_for_recipients(&legacy, Format::Json, &trusted, &ring)?;
    let opened = open_file(&migrated, Format::Json, &approved)?;
    assert_eq!(opened.meta.version, 2);
    assert_eq!(opened.meta.file_id, old.meta.file_id);
    assert_eq!(opened.meta.recipients.len(), 1);
    assert_eq!(
        opened.meta.recipients[0].user,
        Some(user_bytes(&approved.user.public_key()?))
    );
    assert_eq!(ring.resolved.get(), 0);
    assert!(matches!(
        decrypt(&migrated, Format::Json, &ring, false),
        Err(Error::NoRecipient)
    ));
    assert!(matches!(
        decrypt(&migrated, Format::Json, &unapproved, false),
        Err(Error::NoRecipient)
    ));
    let (path, token, _) = opened
        .values
        .iter()
        .find(|(_, _, value)| value.is_some())
        .expect("inline value");
    assert!(open_value(&old.key, &opened.meta.file_id, path, token).is_err());
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&decrypt(
            &migrated,
            Format::Json,
            &approved,
            false
        )?)
        .expect("migrated plain"),
        serde_json::from_slice::<serde_json::Value>(plain).expect("original plain")
    );
    Ok(())
}

#[test]
fn explicit_legacy_edit_authenticates_only_the_supplied_roster_with_the_existing_key() -> Result<()>
{
    let ring = Ring::new()?;
    let approved = Ring::new()?;
    let source = encrypt(
        br#"{"keep":"private","change":"before"}"#,
        Format::Json,
        &ring.roster()?,
        &ring,
    )?;
    let legacy = as_legacy(&source, Format::Json, &ring)?;
    let old = open_file(&legacy, Format::Json, &ring)?;
    let trusted = Recipients {
        vault: false,
        users: vec![approved.user.public_key()?],
    };
    let edited = reencrypt_for_recipients(
        &legacy,
        br#"{"keep":"private","change":"after"}"#,
        Format::Json,
        &trusted,
        &ring,
    )?;
    let opened = open_file(&edited, Format::Json, &approved)?;
    assert_eq!(opened.meta.version, 2);
    assert_eq!(opened.meta.file_id, old.meta.file_id);
    assert_eq!(opened.meta.recipients.len(), 1);
    let before: serde_json::Value = serde_json::from_slice(&legacy).expect("legacy json");
    let after: serde_json::Value = serde_json::from_slice(&edited).expect("edited json");
    assert_eq!(before["keep"], after["keep"]);
    assert_eq!(
        open_value(
            &old.key,
            &opened.meta.file_id,
            &[Segment::Key("change".to_owned())],
            after["change"].as_str().expect("changed token")
        )?,
        Scalar::Str("after".to_owned())
    );
    assert!(matches!(
        decrypt(&edited, Format::Json, &ring, false),
        Err(Error::NoRecipient)
    ));
    Ok(())
}

#[test]
fn user_key_access_does_not_authorize_replacing_an_authenticated_vault_recipient() -> Result<()> {
    let mut ring = Ring::new()?;
    let source = encrypt(
        br#"{"secret":"private"}"#,
        Format::Json,
        &ring.roster()?,
        &ring,
    )?;
    let original = meta_of(&source, Format::Json)?;
    ring.vault = VaultId::new_random();
    assert!(decrypt(&source, Format::Json, &ring, false).is_ok());
    assert!(matches!(
        rotate(&source, Format::Json, &ring),
        Err(Error::RecipientVaultMismatch)
    ));
    assert!(matches!(
        update_keys(&source, Format::Json, &[], &[], &ring),
        Err(Error::RecipientVaultMismatch)
    ));
    let edited = reencrypt(&source, br#"{"secret":"changed"}"#, Format::Json, &ring)?;
    let retained = meta_of(&edited, Format::Json)?;
    assert_eq!(retained.recipients[0].vault, original.recipients[0].vault);
    assert_eq!(
        retained.recipients[0].wrapped,
        original.recipients[0].wrapped
    );
    Ok(())
}

fn fixture_ring() -> Result<Ring<Kek>> {
    Ok(Ring {
        vault: VaultId::from_bytes([0x31; 16]),
        vault_key: Kek::from_bytes(&Zeroizing::new([0x42; 32])),
        user: UserKeyset::generate()?,
        resolved: Cell::new(0),
    })
}

#[test]
fn frozen_v1_fixture_opens_and_migrates_only_with_an_explicit_complete_roster() -> Result<()> {
    let source = include_bytes!("../../tests/fixtures/devsecrets-v1/sample.json");
    let ring = fixture_ring()?;
    let old = open_file(source, Format::Json, &ring)?;
    assert_eq!(old.meta.version, 1);
    let plain = decrypt(source, Format::Json, &ring, false)?;
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&plain).expect("fixture plaintext"),
        serde_json::json!({"secret":"TEST-ONLY-FIXTURE", "count":7, "ref":"rs-pass://-/missing/password"})
    );
    assert!(matches!(
        rotate(source, Format::Json, &ring),
        Err(Error::UnauthenticatedRecipients)
    ));
    let migrated = rotate_for_recipients(
        source,
        Format::Json,
        &Recipients {
            vault: true,
            users: Vec::new(),
        },
        &ring,
    )?;
    let new = open_file(&migrated, Format::Json, &ring)?;
    assert_eq!(new.meta.version, 2);
    assert_eq!(new.meta.file_id, old.meta.file_id);
    assert_eq!(new.meta.recipients.len(), 1);
    assert_eq!(ring.resolved.get(), 0);
    assert_eq!(
        decrypt(&migrated, Format::Json, &ring, false)?.as_slice(),
        plain.as_slice()
    );
    let (path, token, _) = new
        .values
        .iter()
        .find(|(_, _, value)| value.is_some())
        .expect("inline fixture value");
    assert!(open_value(&old.key, &new.meta.file_id, path, token).is_err());
    Ok(())
}

#[test]
fn frozen_v2_fixture_verifies_the_roster_and_keeps_an_unchanged_edit_byte_identical() -> Result<()>
{
    let source = include_bytes!("../../tests/fixtures/devsecrets-v2/sample.json");
    let ring = fixture_ring()?;
    let opened = open_file(source, Format::Json, &ring)?;
    assert_eq!(opened.meta.version, 2);
    assert_eq!(opened.meta.recipients.len(), 1);
    assert_eq!(opened.meta.recipients[0].vault, ring.vault_id());
    let plain = decrypt(source, Format::Json, &ring, false)?;
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&plain).expect("fixture plaintext"),
        serde_json::json!({"secret":"TEST-ONLY-FIXTURE", "count":7, "ref":"rs-pass://-/missing/password"})
    );
    assert_eq!(
        reencrypt(source, &plain, Format::Json, &ring)?.as_slice(),
        source
    );
    assert!(rotate(source, Format::Json, &ring).is_ok());
    assert_eq!(ring.resolved.get(), 0);
    Ok(())
}

#[test]
fn removing_the_last_recipient_refuses_an_unreadable_v2_output() -> Result<()> {
    let ring = Ring::new()?;
    let user = ring.user.public_key()?;
    let source = encrypt(
        br#"{"secret":"private"}"#,
        Format::Json,
        &Recipients {
            vault: false,
            users: vec![user.clone()],
        },
        &ring,
    )?;
    assert!(matches!(
        update_keys(
            &source,
            Format::Json,
            &[],
            &[hex(&user.fingerprint())],
            &ring
        ),
        Err(Error::Parse { .. })
    ));
    assert!(decrypt(&source, Format::Json, &ring, false).is_ok());
    Ok(())
}
