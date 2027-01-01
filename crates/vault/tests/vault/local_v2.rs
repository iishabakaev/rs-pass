//! Recovery and failed writes through the public local vault APIs.

use std::{fs, io, path::Path};

use minicbor::bytes::ByteSlice;
use rs_pass_crypto::SecretKey;
use rs_pass_model::{Attachments, Item, ItemId, ItemKind, Note, SecretText, Timestamp, VaultId};
use rs_pass_vault::{
    EmergencyKitV2, Error, LocalVaultV2, Result, RootPinV2, Scope, Vault, VaultProfile,
};
use rusqlite::{Connection, ErrorCode, params};
use secrecy::{ExposeSecret, SecretString};

type Test = Result<(), Box<dyn std::error::Error>>;

fn password() -> SecretString {
    SecretString::from("synthetic")
}

fn create(dir: &tempfile::TempDir) -> Result<(LocalVaultV2, EmergencyKitV2)> {
    LocalVaultV2::create_for_tests(&dir.path().join("vault.rspass"), &password())
}

fn reopen(kit: &EmergencyKitV2) -> Result<LocalVaultV2> {
    LocalVaultV2::unlock(&kit.vault_path, &password(), &kit.secret_key, &kit.pin)
}

fn draft(vault_id: VaultId) -> Item {
    Item {
        id: ItemId::new_random(),
        vault_id,
        title: "Itinerary".into(),
        tags: vec![],
        favorite: false,
        notes: None,
        custom: vec![],
        created: Timestamp(1),
        modified: Timestamp(1),
        deleted_at: None,
        attachments: Attachments::default(),
        kind: ItemKind::Note(Note {
            body: SecretText::from("Platform four".to_owned()),
        }),
    }
}

fn revised(mut item: Item) -> Item {
    item.title = "Return trip".into();
    item.kind = ItemKind::Note(Note {
        body: SecretText::from("Platform six".to_owned()),
    });
    item
}

fn check_note(item: &Item, title: &str, body: &str) {
    assert_eq!(item.title, title);
    assert!(matches!(&item.kind, ItemKind::Note(note) if note.body.expose() == body));
}

fn save_twice(vault: &mut LocalVaultV2) -> Result<ItemId> {
    let note = draft(vault.id());
    let id = note.id;
    vault.put(note)?;
    vault.put(revised(vault.get(id)?))?;
    Ok(id)
}

fn record_count(db: &Connection) -> rusqlite::Result<i64> {
    db.query_row("SELECT count(*) FROM records", [], |row| row.get(0))
}

fn same_contents(path: &Path, backup: &Path) -> io::Result<bool> {
    Ok(fs::read(path)? == fs::read(backup)?)
}

#[test]
fn an_interactive_edit_cannot_replace_a_newer_signed_version() -> Test {
    let dir = tempfile::tempdir()?;
    let (mut writer, kit) = create(&dir)?;
    let note = draft(writer.id());
    let id = note.id;
    writer.put(note)?;
    let mut other = reopen(&kit)?;
    let result = writer.edit_current(id, |pending| -> Result<()> {
        other.put(revised(other.get(id)?))?;
        pending.title = "Stale draft".into();
        Ok(())
    });
    assert!(matches!(result, Err(Error::EditConflict)));
    check_note(&writer.get(id)?, "Return trip", "Platform six");
    assert_eq!(writer.history(id)?.len(), 1);
    writer.edit_current(id, |pending| -> Result<()> {
        other.put(draft(other.id()))?;
        pending.title = "Updated trip".into();
        Ok(())
    })?;
    check_note(&reopen(&kit)?.get(id)?, "Updated trip", "Platform six");
    assert_eq!(writer.history(id)?.len(), 2);
    Ok(())
}

#[test]
fn delivered_kit_recovers_the_note_and_its_previous_version() -> Test {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("original.rspass");
    let mut delivered = None;
    let (mut vault, _) =
        LocalVaultV2::create_with_kit_delivery_for_tests(&path, &password(), |kit| {
            assert!(!path.exists());
            delivered = Some(kit.to_text());
            Ok(())
        })?;
    let vault_id = vault.id();
    let id = save_twice(&mut vault)?;
    drop(vault);

    let copy = dir.path().join("restored.rspass");
    fs::copy(path, &copy)?;
    let text = delivered.ok_or(Error::Format)?;
    let field = |prefix: &str| {
        text.expose_secret()
            .lines()
            .find_map(|line| line.strip_prefix(prefix))
            .map(str::trim)
            .ok_or(Error::Format)
    };
    let secret = SecretKey::parse(field("Secret Key:")?)?;
    let pin = RootPinV2::parse(field("Root Pin:")?)?;
    assert_eq!(VaultProfile::inspect(&copy)?, VaultProfile::V2);
    assert!(matches!(
        Vault::unlock(&copy, &password(), &secret),
        Err(Error::NewerFormat)
    ));

    let recovered = LocalVaultV2::unlock(&copy, &password(), &secret, &pin)?;
    assert_eq!(recovered.id(), vault_id);
    let list = recovered.list(Scope::Active)?;
    assert_eq!(list.len(), 1);
    assert_eq!(list[0].id, id);
    assert_eq!(list[0].title, "Return trip");
    check_note(&recovered.get(id)?, "Return trip", "Platform six");
    let history = recovered.history(id)?;
    assert_eq!(history.len(), 1);
    assert_eq!(history[0].item.id, id);
    check_note(&history[0].item, "Itinerary", "Platform four");
    Ok(())
}

#[test]
fn legacy_vault_stays_writable_with_its_original_kit() -> Test {
    let dir = tempfile::tempdir()?;
    let backup = dir.path().join("legacy.rspass");
    let (mut legacy, kit) = Vault::create_for_tests(&backup, &password())?;
    let note = draft(legacy.id());
    let id = note.id;
    legacy.put(note)?;
    drop(legacy);
    Connection::open(&backup)?.pragma_update(None, "user_version", 0)?;

    // Restore V1 to the same path while the V2 creator is delivering its kit.
    let path = dir.path().join("restored.rspass");
    let mut pin = None;
    let raced = LocalVaultV2::create_with_kit_delivery_for_tests(&path, &password(), |new| {
        pin = Some(new.pin);
        assert!(!path.exists());
        fs::copy(&backup, &path).map_err(|source| Error::Io {
            op: "restore legacy vault",
            source,
        })?;
        Ok(())
    });
    assert!(matches!(raced, Err(Error::Exists(_))));
    let pin = pin.ok_or(Error::Format)?;
    assert_eq!(VaultProfile::inspect(&path)?, VaultProfile::V1);
    assert!(matches!(
        LocalVaultV2::unlock(&path, &password(), &kit.secret_key, &pin),
        Err(Error::Format)
    ));
    let occupied = LocalVaultV2::create_with_kit_delivery_for_tests(&path, &password(), |_| {
        panic!("issued a replacement kit for an existing vault")
    });
    assert!(matches!(occupied, Err(Error::Exists(_))));
    assert!(
        same_contents(&path, &backup)?,
        "V2 modified the legacy file"
    );

    let mut legacy = Vault::unlock(&path, &password(), &kit.secret_key)?;
    legacy.put(revised(legacy.get(id)?))?;
    drop(legacy);

    assert_eq!(VaultProfile::inspect(&path)?, VaultProfile::V1);
    let reopened = Vault::unlock(&path, &password(), &kit.secret_key)?;
    check_note(&reopened.get(id)?, "Return trip", "Platform six");
    let history = reopened.history(id)?;
    assert_eq!(history.len(), 1);
    check_note(&history[0].item, "Itinerary", "Platform four");
    Ok(())
}

#[test]
fn mixing_two_kits_with_the_same_password_never_unlocks() -> Test {
    let dir = tempfile::tempdir()?;
    let (mut vault, kit) = create(&dir)?;
    let note = draft(vault.id());
    let id = note.id;
    vault.put(note)?;
    drop(vault);
    let (_, other) = LocalVaultV2::create_for_tests(&dir.path().join("other.rspass"), &password())?;

    let wrong = LocalVaultV2::unlock(&kit.vault_path, &password(), &kit.secret_key, &other.pin);
    assert!(matches!(wrong, Err(Error::Unlock)));
    let wrong = LocalVaultV2::unlock(&kit.vault_path, &password(), &other.secret_key, &kit.pin);
    assert!(matches!(wrong, Err(Error::Unlock)));
    check_note(&reopen(&kit)?.get(id)?, "Itinerary", "Platform four");
    Ok(())
}

#[test]
fn failed_kit_delivery_leaves_the_name_available_for_retry() -> Test {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("vault.rspass");
    let mut undelivered = None;
    let failed = LocalVaultV2::create_with_kit_delivery_for_tests(&path, &password(), |kit| {
        assert!(!path.exists());
        undelivered = Some(kit.pin);
        Err(Error::Io {
            op: "deliver kit",
            source: io::ErrorKind::BrokenPipe.into(),
        })
    });
    assert!(
        matches!(failed, Err(Error::Io { op: "deliver kit", source })
        if source.kind() == io::ErrorKind::BrokenPipe)
    );
    assert!(!path.try_exists()?);
    let (_, retry) = LocalVaultV2::create_for_tests(&path, &password())?;
    assert_ne!(retry.pin, undelivered.ok_or(Error::Format)?);
    assert_eq!(reopen(&retry)?.id(), retry.vault_id);
    Ok(())
}

#[test]
fn a_changed_signed_header_stops_open_and_active_sessions() -> Test {
    let dir = tempfile::tempdir()?;
    let (mut vault, kit) = create(&dir)?;
    let note = draft(vault.id());
    let id = note.id;
    vault.put(note)?;
    let db = Connection::open(&kit.vault_path)?;
    let header: Vec<u8> = db.query_row(
        "SELECT value FROM meta WHERE key='signed_header_v2'",
        [],
        |r| r.get(0),
    )?;
    // Change the final byte of the certificate digest, preserving CBOR, pin, wraps and signature.
    let (body, signature): (&ByteSlice, &ByteSlice) = minicbor::decode(&header)?;
    let mut body = body.to_vec();
    *body.last_mut().ok_or(Error::Format)? ^= 1;
    let body: &ByteSlice = body.as_slice().into();
    let changed = minicbor::to_vec((body, signature))?;
    assert_eq!(
        db.execute(
            "UPDATE meta SET value=?1 WHERE key='signed_header_v2'",
            [changed],
        )?,
        1
    );

    assert!(matches!(vault.get(id), Err(Error::Format)));
    assert!(matches!(vault.put(draft(vault.id())), Err(Error::Format)));
    drop(vault);
    assert!(matches!(
        reopen(&kit),
        Err(Error::Crypto(rs_pass_crypto::Error::Signature))
    ));
    assert_eq!(record_count(&db)?, 1);
    Ok(())
}

#[test]
fn a_substituted_signature_blocks_disclosure_and_further_edits() -> Test {
    let dir = tempfile::tempdir()?;
    let (mut vault, kit) = create(&dir)?;
    let id = save_twice(&mut vault)?;
    let mut edit = vault.get(id)?;
    edit.title = "Connecting train".into();

    // Leave the latest ciphertext decryptable. Its signature now belongs to the previous revision.
    let db = Connection::open(&kit.vault_path)?;
    let changed = db.execute(
        "UPDATE records SET signature=(SELECT signature FROM records ORDER BY seq LIMIT 1)
         WHERE seq=(SELECT max(seq) FROM records)",
        [],
    )?;
    assert_eq!(changed, 1);
    assert!(matches!(vault.list(Scope::All), Err(Error::Integrity(i)) if i == id));
    assert!(matches!(vault.get(id), Err(Error::Integrity(i)) if i == id));
    assert!(matches!(vault.history(id), Err(Error::Integrity(i)) if i == id));
    assert!(matches!(vault.put(edit), Err(Error::Integrity(i)) if i == id));
    assert_eq!(record_count(&db)?, 2);
    drop(vault);
    assert!(matches!(reopen(&kit), Err(Error::Integrity(i)) if i == id));
    Ok(())
}

#[test]
fn a_signed_row_cannot_be_moved_into_another_notes_history() -> Test {
    let dir = tempfile::tempdir()?;
    let (mut vault, kit) = create(&dir)?;
    let first = draft(vault.id());
    let second = revised(draft(vault.id()));
    let (source, target) = (first.id, second.id);
    vault.put(first)?;
    vault.put(second)?;
    assert!(vault.history(target)?.is_empty());

    let moved = Connection::open(&kit.vault_path)?.execute(
        "UPDATE records SET item_id=?1 WHERE item_id=?2",
        params![target.as_bytes(), source.as_bytes()],
    )?;
    assert_eq!(moved, 1);
    assert!(matches!(vault.history(target), Err(Error::Integrity(i)) if i == target));
    assert!(matches!(vault.get(target), Err(Error::Integrity(i)) if i == target));
    drop(vault);
    assert!(matches!(reopen(&kit), Err(Error::Integrity(i)) if i == target));
    Ok(())
}

#[test]
fn a_missing_signature_component_in_history_is_not_hidden_by_a_valid_head() -> Test {
    let dir = tempfile::tempdir()?;
    let (mut vault, kit) = create(&dir)?;
    let id = save_twice(&mut vault)?;
    // Drop just the Ed25519 tail of the first signature, keeping its V2 tag and ML-DSA part.
    let changed = Connection::open(&kit.vault_path)?.execute(
        "UPDATE records SET signature=substr(signature,1,length(signature)-64)
         WHERE seq=(SELECT min(seq) FROM records)",
        [],
    )?;
    assert_eq!(changed, 1);
    assert!(matches!(vault.get(id), Err(Error::Integrity(i)) if i == id));
    assert!(matches!(vault.history(id), Err(Error::Integrity(i)) if i == id));
    assert!(matches!(vault.list(Scope::Active), Err(Error::Integrity(i)) if i == id));
    drop(vault);
    assert!(matches!(reopen(&kit), Err(Error::Integrity(i)) if i == id));
    Ok(())
}

#[test]
fn recovery_requires_both_signature_components_on_the_previous_revision() -> Test {
    let dir = tempfile::tempdir()?;
    let (mut vault, kit) = create(&dir)?;
    let id = save_twice(&mut vault)?;
    drop(vault);
    let db = Connection::open(&kit.vault_path)?;
    let signature: Vec<u8> = db.query_row(
        "SELECT signature FROM records ORDER BY seq LIMIT 1",
        [],
        |r| r.get(0),
    )?;
    let target = dir.path().join("copy");
    // Keep the tag, packet length and latest revision intact. Change ML-DSA and Ed25519 separately.
    for offset in [1, signature.len() - 1] {
        let mut damaged = signature.clone();
        damaged[offset] ^= 1;
        assert_eq!(
            db.execute(
                "UPDATE records SET signature=?1 WHERE seq=(SELECT min(seq) FROM records)",
                [damaged],
            )?,
            1
        );
        let original = fs::read(&kit.vault_path)?;
        let result = LocalVaultV2::recover_to(
            &kit.vault_path,
            &target,
            &password(),
            &kit.secret_key,
            &kit.pin,
        );
        assert!(matches!(result, Err(Error::Integrity(i)) if i == id));
        let unchanged = fs::read(&kit.vault_path)? == original;
        assert!(unchanged, "recovery modified its input");
        assert_eq!(fs::read_dir(dir.path())?.count(), 1);
    }
    Ok(())
}

#[test]
fn a_newer_signed_note_cannot_hide_the_loss_of_a_previously_read_edit() -> Test {
    let dir = tempfile::tempdir()?;
    let (mut vault, kit) = create(&dir)?;
    let note = draft(vault.id());
    let id = note.id;
    vault.put(note)?;

    let mut writer = reopen(&kit)?;
    writer.put(revised(writer.get(id)?))?;
    check_note(&vault.get(id)?, "Return trip", "Platform six");
    writer.put(draft(writer.id()))?;
    drop(writer);

    // The row count matches the reader's last snapshot and the newest clock has advanced.
    let intact = dir.path().join("complete.rspass");
    fs::copy(&kit.vault_path, &intact)?;
    let db = Connection::open(&kit.vault_path)?;
    let lost = db.execute(
        "DELETE FROM records WHERE seq=(SELECT max(seq) FROM records WHERE item_id=?1)",
        [id.as_bytes()],
    )?;
    assert_eq!(lost, 1);
    assert!(matches!(vault.get(id), Err(Error::Format)));
    assert!(matches!(vault.put(draft(vault.id())), Err(Error::Format)));
    assert_eq!(record_count(&db)?, 2);
    drop(db);

    fs::copy(&intact, &kit.vault_path)?;
    check_note(&vault.get(id)?, "Return trip", "Platform six");
    Ok(())
}

#[test]
fn a_session_rejects_different_history_with_the_same_count_and_latest_revision() -> Test {
    let dir = tempfile::tempdir()?;
    let (mut original, kit) = create(&dir)?;
    let id = save_twice(&mut original)?;
    let mut latest = original.get(id)?;
    latest.title = "Round trip".into();
    original.put(latest)?;
    drop(original);

    // Two partial snapshots retain the same current note and different prior edits.
    let other = dir.path().join("other.rspass");
    fs::copy(&kit.vault_path, &other)?;
    for (path, offset) in [(&kit.vault_path, 0), (&other, 1)] {
        let db = Connection::open(path)?;
        assert_eq!(db.execute(
            "DELETE FROM records WHERE seq=(SELECT seq FROM records ORDER BY seq LIMIT 1 OFFSET ?1)",
            [offset],
        )?, 1);
        assert_eq!(record_count(&db)?, 2);
    }

    let mut session = reopen(&kit)?;
    assert_eq!(session.get(id)?.title, "Round trip");
    assert_eq!(session.history(id)?[0].item.title, "Return trip");
    fs::copy(&other, &kit.vault_path)?;
    assert!(matches!(session.history(id), Err(Error::Format)));
    let backup = dir.path().join("backup.rspass");
    assert!(matches!(session.backup_to(&backup), Err(Error::Format)));
    assert!(!backup.try_exists()?);
    assert!(matches!(
        session.put(draft(session.id())),
        Err(Error::Format)
    ));
    Ok(())
}

#[test]
fn busy_commit_keeps_the_old_note_visible_until_retry() -> Test {
    let dir = tempfile::tempdir()?;
    let (mut vault, kit) = create(&dir)?;
    let note = draft(vault.id());
    let id = note.id;
    vault.put(note)?;
    let edit = revised(vault.get(id)?);

    // A reader allows this writer to begin and insert, but blocks COMMIT in rollback journal mode.
    let mut db = Connection::open(&kit.vault_path)?;
    let reader = db.transaction()?;
    assert_eq!(record_count(&reader)?, 1);
    let failed = vault.put(edit.clone());
    assert!(matches!(failed, Err(Error::Storage(e))
        if e.sqlite_error_code() == Some(ErrorCode::DatabaseBusy)));
    reader.rollback()?;

    assert_eq!(record_count(&db)?, 1);
    let list = vault.list(Scope::Active)?;
    assert_eq!(list.len(), 1);
    assert_eq!(list[0].title, "Itinerary");
    check_note(&vault.get(id)?, "Itinerary", "Platform four");
    assert!(vault.history(id)?.is_empty());

    vault.put(edit)?;
    assert_eq!(vault.list(Scope::Active)?[0].title, "Return trip");
    drop(vault);
    assert_eq!(record_count(&db)?, 2);
    let recovered = reopen(&kit)?;
    check_note(&recovered.get(id)?, "Return trip", "Platform six");
    let history = recovered.history(id)?;
    assert_eq!(history.len(), 1);
    check_note(&history[0].item, "Itinerary", "Platform four");
    Ok(())
}
