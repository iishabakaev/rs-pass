use rs_pass_model::{Hlc, Item, ItemKind, SecretText, UrlRule};
use secrecy::SecretString;

use super::*;
use crate::{FileSecretKeyStore, Scope, new_login};

fn pair() -> Result<(tempfile::TempDir, Vault, Vault, Item)> {
    let dir = tempfile::tempdir().map_err(|e| Error::KeyStore(e.to_string()))?;
    let password = SecretString::from("test");
    let (mut owner, kit) = Vault::create_for_tests(&dir.path().join("a"), &password)?;
    let item =
        new_login("https://a.test", "a", "initial", None, UrlRule::Domain).ok_or(Error::Format)?;
    owner.put(item.clone())?;
    let folder = dir.path().join("folder");
    owner.sync_attach(&folder)?;
    owner.sync_now()?;
    let peer = Vault::join(&folder, &dir.path().join("b"), &password, &kit.secret_key)?;
    Ok((dir, owner, peer, item))
}

fn reopen(v: &Vault) -> Result<Vault> {
    Vault::unlock_with_key(v.store.path(), v.kek())
}

#[test]
fn rejected_second_record_rolls_back_the_entire_log_and_its_report() -> Result<()> {
    let (_dir, mut a, mut b, mut item) = pair()?;
    let id = item.id;
    let peer = b.author.device;
    assert!(!a.devices.contains_key(&peer));
    if let ItemKind::Login(login) = &mut item.kind {
        login.password = Some(SecretText::from("local".to_owned()));
    }
    item.favorite = true;
    a.put(item.clone())?;
    item.favorite = false;
    item.title = "remote".into();
    if let ItemKind::Login(login) = &mut item.kind {
        login.password = Some(SecretText::from("peer".to_owned()));
    }
    b.put(item)?;
    b.put(new_login("https://b.test", "b", "second", None, UrlRule::Domain).ok_or(Error::Format)?)?;
    b.sync_now()?;
    let before = a.times()?;
    let clock = a.clock;
    let devices = a.devices.clone();
    a.store.conn().execute_batch(
        "CREATE TEMP TRIGGER fail_second BEFORE INSERT ON records
         WHEN NEW.device_id != (SELECT device_id FROM records ORDER BY seq LIMIT 1)
           AND EXISTS (SELECT 1 FROM records WHERE device_id = NEW.device_id)
         BEGIN SELECT RAISE(ABORT, 'second record'); END;",
    )?;
    let failed = a.sync_now()?;
    assert_eq!(failed.errors.len(), 1);
    assert_eq!(failed.errors[0].0, peer);
    assert_eq!(
        (failed.pulled, failed.merged, failed.refused_frames),
        (0, 0, 0)
    );
    assert_eq!(failed.conflicts.len(), 0);
    assert!(a.store.conn().is_autocommit());
    assert_eq!(a.devices, devices);
    assert_eq!(a.devices()?.len(), 1);
    assert_eq!(a.clock, clock);
    assert_eq!(a.times()?, before);
    assert!(a.cursor(&cursor_key(peer))?.is_none());
    assert_eq!(a.get(id)?.title, "a.test");
    assert_eq!(reopen(&a)?.list(Scope::Active)?.len(), 1);
    a.store.conn().execute_batch("DROP TRIGGER fail_second")?;
    let retried = a.sync_now()?;
    assert!(retried.errors.is_empty());
    assert_eq!((retried.pulled, retried.merged), (2, 1));
    assert!(
        retried
            .conflicts
            .iter()
            .any(|conflict| conflict.item == id && conflict.secret)
    );
    assert!(a.cursor(&cursor_key(peer))?.is_some());
    assert_eq!(reopen(&a)?.list(Scope::Active)?.len(), 2);
    Ok(())
}

#[test]
fn earlier_tombstone_advances_committed_head_but_an_old_file_still_fails() -> Result<()> {
    let (dir, mut a, mut b, mut item) = pair()?;
    let id = item.id;
    b.clock = Hlc::new(8_000_000_000_000, 0);
    b.trash(id)?;
    b.purge(id)?;
    b.sync_now()?;
    let heads = || Box::new(FileSecretKeyStore::new(dir.path().join("heads")));
    a.guard_rollback(heads(), false)?;
    a.clock = Hlc::new(9_000_000_000_000, 0);
    item.title = "unsynced".into();
    a.put(item)?;
    let old = a.clock;
    let path = a.store.path().to_owned();
    drop(a);
    let backup = dir.path().join("before-purge");
    std::fs::copy(&path, &backup).map_err(|e| Error::KeyStore(e.to_string()))?;
    let mut a = Vault::unlock_with_key(&path, b.kek())?;
    a.guard_rollback(heads(), false)?;
    let mut stale = reopen(&a)?;
    assert!(a.sync_now()?.errors.is_empty());
    let records = a.records(id)?;
    assert_eq!(records.len(), 1);
    assert!(records[0].record.deleted && records[0].record.hlc < old);
    drop(a);
    // This session predates the new device's first record and certificate.
    assert_eq!(stale.items(Scope::Active)?.len(), 0);
    stale.guard_rollback(heads(), false)?;
    let mut fresh = Vault::unlock_with_key(&path, b.kek())?;
    fresh.guard_rollback(heads(), false)?;
    assert!(fresh.clock > old);
    assert!(matches!(fresh.get(id), Err(Error::NotFound(_))));
    let mut previous = Vault::unlock_with_key(&backup, b.kek())?;
    assert!(matches!(
        previous.guard_rollback(heads(), false),
        Err(Error::Rollback { .. })
    ));
    Ok(())
}

#[test]
fn purge_after_history_selection_stays_final_on_both_devices() -> Result<()> {
    let (_dir, mut a, mut b, mut item) = pair()?;
    let id = item.id;
    item.title = "edited".into();
    a.put(item)?;
    let mut writer = reopen(&a)?;
    let selected = std::sync::Barrier::new(2);
    let choice = std::thread::scope(|scope| -> Result<_> {
        let task = scope.spawn(|| {
            selected.wait();
            writer.clock = Hlc::new(8_000_000_000_000, 0);
            writer.trash(id)?;
            writer.purge(id)
        });
        let history = a.history(id);
        selected.wait();
        task.join().expect("purge")?;
        history?.pop().ok_or(Error::Format)
    })?;
    a.clock = Hlc::new(9_000_000_000_000, 0);
    assert!(
        matches!(a.restore_revision_from(id, choice.hlc, Some(choice.device)), Err(Error::NotFound(i)) if i == id)
    );
    assert!(matches!(a.put(choice.item), Err(Error::NotFound(i)) if i == id));
    assert!(!a.has_item(id));
    assert!(reopen(&a)?.records(id)?[0].record.deleted);
    assert!(a.sync_now()?.errors.is_empty());
    assert!(b.sync_now()?.errors.is_empty());
    assert!(matches!(reopen(&b)?.get(id), Err(Error::NotFound(i)) if i == id));
    Ok(())
}
