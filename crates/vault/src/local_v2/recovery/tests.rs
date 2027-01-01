use rs_pass_model::{Item, ItemId, ItemKind, SecretText, UrlRule};
use secrecy::ExposeSecret;

use super::*;
use crate::{EmergencyKitV2, Vault, new_login};

type Test = Result<(), Box<dyn std::error::Error>>;

fn password() -> SecretString {
    SecretString::from("synthetic")
}

fn create(path: &Path) -> Result<(LocalVaultV2, EmergencyKitV2)> {
    LocalVaultV2::create_for_tests(path, &password())
}

fn unchanged(path: &Path, original: &[u8]) -> std::io::Result<bool> {
    Ok(fs::read(path)? == original)
}

fn save_twice(vault: &mut LocalVaultV2, attachment: &[u8]) -> Result<ItemId> {
    let mut login = new_login("https://example.test", "", "first", None, UrlRule::Exact)
        .ok_or(Error::Format)?;
    login.attachments.add_bytes("ticket", attachment)?;
    let id = login.id;
    vault.put(login)?;
    let mut edit = vault.get(id)?;
    let ItemKind::Login(fields) = &mut edit.kind else {
        return Err(Error::Format);
    };
    fields.password = Some(SecretText::from("second".to_owned()));
    vault.put(edit)?;
    Ok(id)
}

fn check_login(item: &Item, secret: &str, ticket: &[u8]) {
    assert!(matches!(&item.kind, ItemKind::Login(fields)
        if fields.password.as_ref().is_some_and(|p| p.expose() == secret)));
    assert!(
        item.attachments
            .get("ticket")
            .is_some_and(|file| file.expose() == ticket)
    );
}

fn packets(vault: &LocalVaultV2) -> Result<Vec<Vec<u8>>> {
    let mut packets = vec![vault.id.signed_header.clone(), vault.id.cert.clone()];
    vault.read(|revision, _| {
        packets.push(revision.to_cbor()?);
        Ok(())
    })?;
    Ok(packets)
}

#[test]
fn original_kit_recovers_both_signed_versions_and_attachments_after_loss() -> Test {
    let dir = tempfile::tempdir()?;
    let lost = tempfile::tempdir_in(dir.path())?;
    let source = lost.path().join("original");
    let backup = dir.path().join("backup");
    let restored = dir.path().join("restored");
    let ticket = vec![7; 160 * 1024];
    let (mut original, kit) = create(&source)?;
    let id = save_twice(&mut original, &ticket)?;
    original.backup_to(&backup)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(fs::metadata(&backup)?.permissions().mode() & 0o077, 0);
    }
    let expected = packets(&original)?;
    let key = kit.secret_key.to_text();
    let pin = kit.pin.to_text();
    let vault_id = kit.vault_id;
    drop((original, kit));
    lost.close()?;
    assert!(!source.try_exists()?);

    let key = SecretKey::parse(key.expose_secret())?;
    let pin = RootPinV2::parse(&pin)?;
    let saved = fs::read(&backup)?;
    let vault = LocalVaultV2::recover_to(&backup, &restored, &password(), &key, &pin)?;
    assert_eq!(vault.id(), vault_id);
    assert_eq!(vault.path, restored.canonicalize()?);
    let intact = packets(&vault)? == expected;
    assert!(intact, "signed packets changed");
    drop(vault);
    let mut cold = LocalVaultV2::unlock(&restored, &password(), &key, &pin)?;
    check_login(&cold.get(id)?, "second", &ticket);
    let history = cold.history(id)?;
    assert_eq!(history.len(), 1);
    check_login(&history[0].item, "first", &ticket);
    cold.put(history[0].item.clone())?;
    assert_eq!(cold.history(id)?.len(), 2);
    assert!(unchanged(&backup, &saved)?);
    Ok(())
}

#[test]
fn a_signed_but_unreadable_previous_version_fails_before_installation() -> Test {
    use rs_pass_sync_proto::v2::SignedRevision;

    let dir = tempfile::tempdir()?;
    let source = dir.path().join("source");
    let target = dir.path().join("copy");
    let (mut vault, kit) = create(&source)?;
    let id = save_twice(&mut vault, b"ticket")?;
    let mut previous = None;
    vault.read(|revision, latest| {
        if !latest {
            previous = Some(revision.record().clone());
        }
        Ok(())
    })?;
    let mut record = previous.ok_or(Error::Format)?;
    *record.secret.last_mut().ok_or(Error::Format)? ^= 1;
    let signed = SignedRevision::sign(
        &vault.id.scope,
        vault.id.key_epoch,
        &vault.keys.author,
        &vault.keys.signer,
        record,
    )?;
    let affected = Connection::open(&source)?.execute(
        "UPDATE records SET secret_ct=?1, signature=?2 WHERE seq=(SELECT min(seq) FROM records)",
        [
            signed.record().secret.as_slice(),
            signed.signature().as_bytes().as_slice(),
        ],
    )?;
    assert_eq!(affected, 1);
    drop(vault);
    let original = fs::read(&source)?;
    let result = LocalVaultV2::recover_to(&source, &target, &password(), &kit.secret_key, &kit.pin);
    assert!(matches!(result, Err(Error::Integrity(i)) if i == id));
    assert!(unchanged(&source, &original)?);
    assert!(!target.try_exists()?);
    assert_eq!(fs::read_dir(dir.path())?.count(), 1);
    Ok(())
}

#[test]
fn damaged_history_and_an_occupied_path_leave_both_files_alone() -> Test {
    let dir = tempfile::tempdir()?;
    let source = dir.path().join("source");
    let occupied = dir.path().join("occupied");
    let target = dir.path().join("copy");
    let (mut vault, kit) = create(&source)?;
    let id = save_twice(&mut vault, b"ticket")?;
    let recover =
        |to: &Path| LocalVaultV2::recover_to(&source, to, &password(), &kit.secret_key, &kit.pin);
    let original = fs::read(&source)?;
    fs::write(&occupied, b"unrelated")?;
    for path in [&source, &occupied] {
        assert!(matches!(vault.backup_to(path), Err(Error::Exists(_))));
        assert!(matches!(recover(path), Err(Error::Exists(_))));
    }
    assert!(unchanged(&source, &original)?);
    assert_eq!(fs::read(&occupied)?, b"unrelated");

    let affected = Connection::open(&source)?.execute(
        "UPDATE records SET signature=zeroblob(length(signature))
         WHERE seq=(SELECT min(seq) FROM records)",
        [],
    )?;
    assert_eq!(affected, 1);
    let damaged = fs::read(&source)?;
    assert!(matches!(vault.backup_to(&target), Err(Error::Integrity(i)) if i == id));
    assert!(matches!(recover(&target), Err(Error::Integrity(i)) if i == id));
    assert!(!target.try_exists()?);
    assert!(unchanged(&source, &damaged)?);
    assert_eq!(fs::read_dir(dir.path())?.count(), 2);
    Ok(())
}

#[test]
fn recovery_requires_the_external_kit_and_a_standalone_v2_source() -> Test {
    let dir = tempfile::tempdir()?;
    let source = dir.path().join("source");
    let target = dir.path().join("copy");
    let legacy = dir.path().join("legacy");
    let (_, kit) = create(&source)?;
    let (old, _) = Vault::create_for_tests(&legacy, &password())?;
    drop(old);
    let bytes = fs::read(&legacy)?;
    let recover = |from: &Path, password: &SecretString, key: &SecretKey, pin: &RootPinV2| {
        LocalVaultV2::recover_to(from, &target, password, key, pin)
    };
    assert!(recover(&legacy, &password(), &kit.secret_key, &kit.pin).is_err());
    assert!(unchanged(&legacy, &bytes)?);
    assert!(recover(&source, &password(), &kit.secret_key, &RootPinV2([0; 32])).is_err());
    assert!(recover(&source, &password(), &SecretKey::generate()?, &kit.pin).is_err());
    assert!(
        recover(
            &source,
            &SecretString::from("wrong"),
            &kit.secret_key,
            &kit.pin
        )
        .is_err()
    );
    Connection::open(&source)?.execute("INSERT INTO local_blobs VALUES(x'00', x'01')", [])?;
    assert!(matches!(
        recover(&source, &password(), &kit.secret_key, &kit.pin),
        Err(Error::Format)
    ));
    assert!(!target.try_exists()?);
    assert_eq!(fs::read_dir(dir.path())?.count(), 2);
    Ok(())
}

#[test]
fn a_writer_starting_after_the_snapshot_keeps_its_journal_and_blocks_publication() -> Test {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("source");
    let target = dir.path().join("copy");
    let (mut vault, _) = create(&path)?;
    let id = save_twice(&mut vault, b"ticket")?;
    let source = Source::new(&path)?;
    let mut other = Connection::open(&path)?;
    other.busy_timeout(std::time::Duration::ZERO)?;
    let result = Store::with_v2_snapshot(&source.path, |tx| {
        let writer = other.transaction()?;
        writer.execute("DELETE FROM records", [])?;
        let copy = vault.copy_snapshot(&source, tx, &target);
        assert!(dir.path().join("source-journal").is_file());
        writer.rollback()?;
        copy
    });
    assert!(matches!(result, Err(Error::Exists(_))));
    assert!(!target.try_exists()?);
    check_login(&vault.get(id)?, "second", b"ticket");
    assert_eq!(vault.history(id)?.len(), 1);
    Ok(())
}

#[test]
fn v2_recovery_refuses_wal_without_creating_sidecars() -> Test {
    let dir = tempfile::tempdir()?;
    let source = dir.path().join("source");
    let (vault, _) = create(&source)?;
    Connection::open(&source)?.execute_batch("PRAGMA journal_mode=WAL")?;
    let original = fs::read(&source)?;
    assert_eq!(fs::read_dir(dir.path())?.count(), 1);
    assert!(vault.backup_to(&dir.path().join("copy")).is_err());
    assert!(unchanged(&source, &original)?);
    assert_eq!(fs::read_dir(dir.path())?.count(), 1);
    Ok(())
}

#[test]
fn losing_an_observed_edit_blocks_backup_even_with_a_valid_head() -> Test {
    let dir = tempfile::tempdir()?;
    let source = dir.path().join("source");
    let target = dir.path().join("copy");
    let (mut vault, _) = create(&source)?;
    save_twice(&mut vault, b"ticket")?;
    assert_eq!(
        Connection::open(&source)?.execute(
            "DELETE FROM records WHERE seq=(SELECT min(seq) FROM records)",
            [],
        )?,
        1
    );
    assert!(matches!(vault.backup_to(&target), Err(Error::Format)));
    assert!(!target.try_exists()?);
    Ok(())
}

#[test]
fn journals_and_unfinished_creations_are_preserved_on_either_path() -> Test {
    let dir = tempfile::tempdir()?;
    let source = dir.path().join("source");
    let target = dir.path().join("copy");
    let (vault, kit) = create(&source)?;
    let original = fs::read(&source)?;
    for suffix in ["-wal", "-journal", "-shm", "-creating"] {
        for name in ["source", "copy"] {
            let orphan = dir.path().join(format!("{name}{suffix}"));
            fs::write(&orphan, b"preserve")?;
            assert!(vault.backup_to(&target).is_err());
            assert!(
                LocalVaultV2::recover_to(&source, &target, &password(), &kit.secret_key, &kit.pin)
                    .is_err()
            );
            assert!(!target.try_exists()?);
            assert_eq!(fs::read(&orphan)?, b"preserve");
            fs::rename(&orphan, orphan.with_extension("aside"))?;
        }
    }
    assert!(unchanged(&source, &original)?);
    Ok(())
}

#[cfg(unix)]
#[test]
fn symlinks_and_replacement_during_the_snapshot_block_publication() -> Test {
    use std::os::unix::fs::symlink;

    let dir = tempfile::tempdir()?;
    let path = dir.path().join("source");
    let target = dir.path().join("copy");
    let (vault, kit) = create(&path)?;
    let original = fs::read(&path)?;
    let link = dir.path().join("link");
    symlink(&path, &link)?;
    assert!(
        LocalVaultV2::recover_to(&link, &target, &password(), &kit.secret_key, &kit.pin).is_err()
    );
    assert!(vault.backup_to(&link).is_err());
    let dangling = dir.path().join("dangling");
    symlink(&target, &dangling)?;
    assert!(vault.backup_to(&dangling).is_err());
    assert_eq!(fs::read_link(&dangling)?, target);
    assert_eq!(fs::read_link(&link)?, path);

    let source = Source::new(&path)?;
    let moved = dir.path().join("moved");
    let result = Store::with_v2_snapshot(&source.path, |tx| {
        fs::rename(&path, &moved).map_err(source_error)?;
        fs::write(&path, b"replacement").map_err(source_error)?;
        vault.copy_snapshot(&source, tx, &target)
    });
    assert!(result.is_err());
    assert!(!target.try_exists()?);
    assert_eq!(fs::read(&path)?, b"replacement");
    assert!(unchanged(&moved, &original)?);
    Ok(())
}
