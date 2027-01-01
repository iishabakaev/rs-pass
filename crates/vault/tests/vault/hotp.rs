//! HOTP consumption across storage, concurrent sessions, sync and membership.

mod custom;

use std::path::PathBuf;
use std::sync::{Arc, Barrier};

use rs_pass_crypto::SecretKey;
use rs_pass_model::{Item, ItemId, ItemKind, Login, SecretText, Timestamp, Totp, VaultId};
use rs_pass_vault::{Error, Result, Role, Vault};
use secrecy::{ExposeSecret, SecretString};

const URI: &str =
    "otpauth://hotp/ACME:alice?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&counter=0&issuer=ACME";

struct Fixture {
    dir: tempfile::TempDir,
    path: PathBuf,
    password: SecretString,
    secret: SecretKey,
}

impl Fixture {
    fn new() -> Result<(Self, Vault)> {
        let dir = tempfile::tempdir().map_err(io)?;
        let path = dir.path().join("a.rspass");
        let password = SecretString::from("correct horse");
        let (vault, kit) = Vault::create_for_tests(&path, &password)?;
        Ok((
            Self {
                dir,
                path,
                password,
                secret: kit.secret_key,
            },
            vault,
        ))
    }

    fn unlock(&self) -> Result<Vault> {
        Vault::unlock(&self.path, &self.password, &self.secret)
    }
}

fn io(error: std::io::Error) -> Error {
    Error::Io {
        op: "HOTP test fixture",
        source: error,
    }
}

fn item(vault_id: VaultId, login: bool, uri: &str) -> Item {
    let uri = SecretText::from(uri.to_owned());
    Item {
        id: ItemId::new_random(),
        vault_id,
        title: "ACME".into(),
        tags: vec!["work".into()],
        favorite: true,
        notes: Some(SecretText::from("keep private note".to_owned())),
        custom: Vec::new(),
        created: Timestamp(1),
        modified: Timestamp(1),
        deleted_at: None,
        attachments: rs_pass_model::Attachments::default(),
        kind: if login {
            ItemKind::Login(Login {
                totp: Some(uri),
                username: Some("alice".into()),
                password: Some(SecretText::from("keep password".to_owned())),
                ..Login::default()
            })
        } else {
            ItemKind::Totp(Totp {
                issuer: Some("ACME".into()),
                account: Some("alice".into()),
                uri,
            })
        },
    }
}

fn uri(item: &Item) -> &str {
    match &item.kind {
        ItemKind::Totp(otp) => otp.uri.expose(),
        ItemKind::Login(login) => login.totp.as_ref().expect("OTP field").expose(),
        _ => panic!("OTP item"),
    }
}

#[test]
fn consumption_commits_counter_and_keeps_other_fields_and_history() -> Result<()> {
    for login in [false, true] {
        let (fixture, mut vault) = Fixture::new()?;
        let original = item(vault.id(), login, URI);
        let id = original.id;
        vault.put(original)?;
        let created = vault.get(id)?.created;
        let code = vault.consume_hotp(id)?;
        assert_eq!((code.counter, code.value.expose_secret()), (0, "755224"));
        drop(vault);
        let mut reopened = fixture.unlock()?;
        let stored = reopened.get(id)?;
        assert!(uri(&stored).contains("counter=1"));
        assert!(uri(&stored).contains("secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"));
        assert_eq!(stored.created, created);
        assert_eq!(stored.tags, ["work"]);
        assert!(stored.favorite);
        assert_eq!(
            stored.notes.as_ref().map(SecretText::expose),
            Some("keep private note")
        );
        if let ItemKind::Login(login) = &stored.kind {
            assert_eq!(
                login.password.as_ref().map(SecretText::expose),
                Some("keep password")
            );
            assert!(login.password_history.is_empty());
        }
        assert_eq!(reopened.history(id)?.len(), 1);
        assert_eq!(reopened.consume_hotp(id)?.value.expose_secret(), "287082");
    }
    Ok(())
}

#[test]
fn simultaneous_stale_sessions_allocate_distinct_counters() -> Result<()> {
    let (fixture, mut first) = Fixture::new()?;
    let original = item(first.id(), false, URI);
    let id = original.id;
    first.put(original)?;
    let mut second = fixture.unlock()?;
    let barrier = Arc::new(Barrier::new(2));
    let other = barrier.clone();
    let a = std::thread::spawn(move || {
        barrier.wait();
        first.consume_hotp(id)
    });
    let b = std::thread::spawn(move || {
        other.wait();
        second.consume_hotp(id)
    });
    let mut codes = [
        a.join().expect("first consumer")?,
        b.join().expect("second consumer")?,
    ];
    codes.sort_by_key(|code| code.counter);
    assert_eq!(
        (codes[0].counter, codes[0].value.expose_secret()),
        (0, "755224")
    );
    assert_eq!(
        (codes[1].counter, codes[1].value.expose_secret()),
        (1, "287082")
    );
    assert!(uri(&fixture.unlock()?.get(id)?).contains("counter=2"));
    Ok(())
}

#[test]
fn stale_session_consumes_latest_item_and_refuses_latest_trash() -> Result<()> {
    let (fixture, mut writer) = Fixture::new()?;
    let original = item(writer.id(), false, URI);
    let id = original.id;
    writer.put(original)?;
    let mut stale = fixture.unlock()?;
    let mut renamed = writer.get(id)?;
    renamed.title = "Renamed after unlock".into();
    writer.put(renamed)?;
    assert_eq!(stale.consume_hotp(id)?.counter, 0);
    assert_eq!(stale.get(id)?.title, "Renamed after unlock");
    fixture.unlock()?.trash(id)?;
    let before = fixture.unlock()?.history(id)?.len();
    assert!(matches!(stale.consume_hotp(id), Err(Error::NotFound(found)) if found == id));
    assert_eq!(fixture.unlock()?.history(id)?.len(), before);
    Ok(())
}

#[test]
fn invalid_or_exhausted_hotp_and_missing_field_do_not_write() -> Result<()> {
    let (_fixture, mut vault) = Fixture::new()?;
    for source in [
        "otpauth://hotp/x?secret=JBSWY3DPEHPK3PXP",
        "otpauth://hotp/x?secret=JBSWY3DPEHPK3PXP&counter=18446744073709551615",
        "otpauth://totp/x?secret=JBSWY3DPEHPK3PXP",
    ] {
        let original = item(vault.id(), false, source);
        let id = original.id;
        vault.put(original)?;
        assert!(vault.consume_hotp(id).is_err());
        assert!(vault.history(id)?.is_empty());
        assert_eq!(uri(&vault.get(id)?), source);
    }
    let mut original = item(vault.id(), true, URI);
    if let ItemKind::Login(login) = &mut original.kind {
        login.totp = None;
    }
    let id = original.id;
    vault.put(original)?;
    assert!(matches!(vault.consume_hotp(id), Err(Error::NoHotp)));
    assert!(vault.history(id)?.is_empty());
    Ok(())
}

#[test]
fn folder_handoff_stops_sender_at_commit_and_recipient_waits_for_sync() -> Result<()> {
    let (fixture, mut first) = Fixture::new()?;
    let folder = fixture.dir.path().join("shared");
    std::fs::create_dir(&folder).map_err(io)?;
    let original = item(first.id(), true, URI);
    let id = original.id;
    first.put(original)?;
    first.sync_attach(&folder)?;
    first.sync_now()?;
    let mut second = Vault::join(
        &folder,
        &fixture.dir.path().join("b.rspass"),
        &fixture.password,
        &fixture.secret,
    )?;
    let mut stale = second.get(id)?;
    first.sync_now()?;
    let first_device = current_device(&first)?;
    let second_device = current_device(&second)?;
    assert!(matches!(second.consume_hotp(id), Err(Error::HotpOtherDevice(d)) if d == first_device));
    assert_eq!(first.consume_hotp(id)?.counter, 0);
    let mut stale_sender = fixture.unlock()?;
    let barrier = Barrier::new(2);
    let next = std::thread::scope(|scope| -> Result<u64> {
        let consume = scope.spawn(|| {
            barrier.wait();
            stale_sender.consume_hotp(id)
        });
        barrier.wait();
        first.transfer_hotp(id, second_device)?;
        match consume.join().expect("racing consumer") {
            Ok(code) if code.counter == 1 => Ok(2),
            Err(Error::HotpOtherDevice(device)) if device == second_device => Ok(1),
            other => panic!("unexpected racing allocator outcome: {other:?}"),
        }
    })?;
    drop(first);
    let mut first = fixture.unlock()?;
    assert!(matches!(first.consume_hotp(id), Err(Error::HotpOtherDevice(d)) if d == second_device));
    assert!(matches!(
        first.transfer_hotp(id, second_device),
        Err(Error::HotpOtherDevice(_))
    ));
    assert!(matches!(
        second.consume_hotp(id),
        Err(Error::HotpOtherDevice(_))
    ));
    // The receiver edits the same URI while it still sees the old generation.
    if let ItemKind::Login(login) = &mut stale.kind {
        login.totp = Some(SecretText::from(URI.replace("ACME:alice", "ACME:renamed")));
    }
    second.put(stale)?;
    first.sync_now()?;
    second.sync_now()?;
    assert_eq!(second.consume_hotp(id)?.counter, next);
    second.transfer_hotp(id, first_device)?;
    assert!(matches!(
        first.consume_hotp(id),
        Err(Error::HotpOtherDevice(_))
    ));
    second.sync_now()?;
    first.sync_now()?;
    assert_eq!(first.consume_hotp(id)?.counter, next + 1);
    assert!(matches!(
        second.consume_hotp(id),
        Err(Error::HotpOtherDevice(_))
    ));
    Ok(())
}

fn current_device(vault: &Vault) -> Result<rs_pass_model::DeviceId> {
    Ok(vault
        .devices()?
        .into_iter()
        .find(|device| device.current)
        .expect("current device")
        .id)
}

#[test]
fn backup_identity_and_history_cannot_reissue_a_consumed_counter() -> Result<()> {
    let (fixture, mut vault) = Fixture::new()?;
    let original = item(vault.id(), false, URI);
    let id = original.id;
    vault.put(original)?;
    let backup = fixture.dir.path().join("backup.rspass");
    rs_pass_vault::backup(&fixture.path, &backup)?;
    assert_eq!(vault.consume_hotp(id)?.counter, 0);
    let original_revision = vault.history(id)?[0].hlc;
    vault.restore_revision(id, original_revision)?;
    assert_eq!(vault.consume_hotp(id)?.counter, 1);
    let mut copied = Vault::unlock(&backup, &fixture.password, &fixture.secret)?;
    assert!(matches!(copied.consume_hotp(id), Err(Error::HotpBackup)));
    let restored = fixture.dir.path().join("restored.rspass");
    rs_pass_vault::restore(&backup, &restored)?;
    let mut reopened = Vault::unlock(&restored, &fixture.password, &fixture.secret)?;
    assert!(matches!(reopened.consume_hotp(id), Err(Error::HotpBackup)));
    Ok(())
}

#[test]
fn local_rekey_carries_hotp_authority_to_the_replacement_device() -> Result<()> {
    let (fixture, mut vault) = Fixture::new()?;
    let original = item(vault.id(), false, URI);
    let id = original.id;
    vault.put(original)?;
    assert_eq!(vault.consume_hotp(id)?.counter, 0);
    let old_device = current_device(&vault)?;
    let replacement = rs_pass_vault::rekey_account(
        std::slice::from_ref(&fixture.path),
        &fixture.password,
        &fixture.secret,
    )?;
    let mut reopened = Vault::unlock(
        &fixture.path,
        &fixture.password,
        &replacement.kit.secret_key,
    )?;
    let new_device = current_device(&reopened)?;
    assert_ne!(new_device, old_device);
    assert_eq!(reopened.hotp_authority(id)?, new_device);
    assert!(vault.consume_hotp(id).is_err());
    assert_eq!(reopened.consume_hotp(id)?.counter, 1);
    Ok(())
}

#[test]
fn viewer_can_read_hotp_but_cannot_consume_it() -> Result<()> {
    let (fixture, mut owner) = Fixture::new()?;
    let password = SecretString::from("bob password");
    let (bob, _) = Vault::create_for_tests(&fixture.dir.path().join("bob.rspass"), &password)?;
    let mut original = item(owner.id(), false, URI);
    original.custom.push(custom::field("Token"));
    let id = original.id;
    owner.put(original)?;
    let folder = fixture.dir.path().join("shared");
    std::fs::create_dir(&folder).map_err(io)?;
    owner.sync_attach(&folder)?;
    owner.share(bob.member_key(), Role::Viewer)?;
    owner.sync_now()?;
    let mut viewer = bob.join_shared(
        bob.kek(),
        &folder,
        &fixture.dir.path().join("viewer.rspass"),
    )?;
    assert_eq!(uri(&viewer.get(id)?), URI);
    assert!(matches!(viewer.consume_hotp(id), Err(Error::ReadOnly)));
    assert!(matches!(
        viewer.consume_custom_hotp(id, rs_pass_vault::CustomHotpField::Label("Token")),
        Err(Error::ReadOnly)
    ));
    assert!(viewer.history(id)?.is_empty());
    assert_eq!(owner.consume_hotp(id)?.counter, 0);
    Ok(())
}
