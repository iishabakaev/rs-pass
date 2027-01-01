use rs_pass_model::{Hlc, Item, UrlRule};
use secrecy::SecretString;

use crate::{Error, Result, Scope, Vault, new_login};

fn setup() -> Result<(tempfile::TempDir, Vault, Item)> {
    let dir = tempfile::tempdir().map_err(|e| Error::KeyStore(e.to_string()))?;
    let (mut vault, _) = Vault::create_for_tests(&dir.path().join("v"), &SecretString::from("pw"))?;
    let item =
        new_login("https://a.test", "a", "pw", None, UrlRule::Domain).ok_or(Error::Format)?;
    vault.put(item.clone())?;
    Ok((dir, vault, item))
}

fn reopen(v: &Vault) -> Result<Vault> {
    Vault::unlock_with_key(v.store.path(), v.kek())
}

fn reader(v: &Vault) -> Result<rusqlite::Connection> {
    v.store.conn().busy_timeout(std::time::Duration::ZERO)?;
    let reader = rusqlite::Connection::open(v.store.path())?;
    reader.execute_batch("BEGIN; SELECT count(*) FROM records;")?;
    Ok(reader)
}

#[test]
fn busy_put_restores_memory_and_allows_durable_retry() -> Result<()> {
    let (_dir, mut v, mut item) = setup()?;
    let id = item.id;
    let before = v.times()?;
    let clock = v.clock;
    let locked = reader(&v)?;
    item.title = "updated".into();
    assert!(matches!(v.put(item.clone()), Err(Error::Storage(_))));
    assert!(v.store.conn().is_autocommit());
    drop(locked);
    assert_eq!(v.clock, clock);
    assert_eq!(v.times()?, before);
    assert_eq!(v.list(Scope::All)?[0].title, "a.test");
    assert_eq!(v.get(id)?.title, "a.test");
    assert_eq!(v.records(id)?.len(), 1);
    v.put(item)?;
    assert_eq!(reopen(&v)?.get(id)?.title, "updated");
    Ok(())
}

#[test]
fn busy_store_transaction_releases_the_writer_and_can_still_nest() -> Result<()> {
    let (_dir, mut v, _) = setup()?;
    let mut next = v.settings()?;
    let old = next.auto_lock_minutes;
    next.auto_lock_minutes += 1;
    let locked = reader(&v)?;
    assert!(matches!(v.set_settings(&next), Err(Error::Storage(_))));
    assert!(v.store.conn().is_autocommit());
    drop(locked);
    assert_eq!(v.settings()?.auto_lock_minutes, old);
    let failed: Result<()> = v.batch(|v| {
        v.set_settings(&next)?;
        Err(Error::Format)
    });
    assert!(matches!(failed, Err(Error::Format)));
    assert_eq!(v.settings()?.auto_lock_minutes, old);
    v.set_settings(&next)?;
    assert_eq!(reopen(&v)?.settings()?.auto_lock_minutes, old + 1);
    Ok(())
}

#[test]
fn busy_nested_import_rolls_back_released_savepoints_and_retries_once() -> Result<()> {
    let (_dir, mut v, item) = setup()?;
    let mut other = item.clone();
    other.title = "other".into();
    let locked = reader(&v)?;
    let import = |v: &mut Vault| v.batch(|v| v.import(vec![other.clone()]));
    assert!(matches!(import(&mut v), Err(Error::Storage(_))));
    assert!(v.store.conn().is_autocommit());
    drop(locked);
    assert_eq!(v.list(Scope::All)?.len(), 1);
    assert_eq!(v.times()?.len(), 1);
    assert_eq!(import(&mut v)?.added, 1);
    assert_eq!(reopen(&v)?.list(Scope::All)?.len(), 2);

    v.batch(|v| {
        let failed: Result<()> = v.batch(|v| {
            v.trash(item.id)?;
            Err(Error::Format)
        });
        assert!(matches!(failed, Err(Error::Format)));
        assert!(!v.store.conn().is_autocommit());
        assert_eq!(v.list(Scope::Active)?.len(), 2);
        v.import(vec![other])
    })?;
    assert_eq!(reopen(&v)?.list(Scope::Active)?.len(), 3);
    Ok(())
}

#[test]
fn trash_and_history_follow_the_other_writers_clock_and_fields() -> Result<()> {
    let (_dir, mut stale, mut item) = setup()?;
    let id = item.id;
    let first = stale.records(id)?[0].record.hlc;
    let mut writer = reopen(&stale)?;
    writer.clock = Hlc::new(9_000_000_000_000, 0);
    item.title = "edited".into();
    writer.put(item.clone())?;
    stale.trash(id)?;
    let deleted = reopen(&stale)?.get(id)?;
    assert!(deleted.deleted_at.is_some());
    assert_eq!(deleted.title, "edited");
    writer.clock = Hlc::new(9_000_000_000_001, 0);
    item.tags.push("new".into());
    writer.put(item)?;
    stale.restore(id)?;
    assert_eq!(reopen(&stale)?.get(id)?.tags, ["new"]);
    writer.clock = Hlc::new(9_000_000_000_002, 0);
    writer.trash(id)?;
    stale.restore_revision(id, first)?;
    let current = reopen(&stale)?.get(id)?;
    assert_eq!(current.title, "a.test");
    assert!(current.deleted_at.is_some());
    Ok(())
}

#[test]
fn current_edit_checks_the_selected_version_and_only_commits_on_some() -> Result<()> {
    let (_dir, mut a, mut item) = setup()?;
    let id = item.id;
    let choice = a.current_revision(id)?;
    let mut b = reopen(&a)?;
    b.store.conn().busy_timeout(std::time::Duration::ZERO)?;
    item.title = "new".into();
    b.put(item)?;
    let latest = b.current_revision(id)?;
    let count = b.records(id)?.len();
    let skipped = a.edit_current(id, |item, hlc, device| {
        assert_eq!((hlc, device), (latest.hlc, latest.device));
        item.title = "discard".into();
        Ok(((hlc, device) == (choice.hlc, choice.device)).then_some(()))
    })?;
    assert_eq!(skipped, None);
    assert_eq!(a.list(Scope::Active)?[0].title, "new");
    let declined = a.edit_current::<()>(id, |_, _, _| Err(Error::UrlMismatch));
    assert!(matches!(declined, Err(Error::UrlMismatch)));
    assert_eq!(b.records(id)?.len(), count);

    let changed = a.edit_current(id, |item, _, _| {
        assert!(matches!(b.trash(id), Err(Error::Storage(_))));
        item.favorite = true;
        Ok(Some(1))
    })?;
    assert_eq!(changed, Some(1));
    let saved = b.get(id)?;
    assert!(saved.favorite && saved.deleted_at.is_none());
    assert_eq!(saved.title, "new");
    assert_eq!(b.records(id)?.len(), count + 1);
    b.trash(id)?;
    assert!(matches!(
        a.edit_current(id, |_, _, _| Ok(Some(()))),
        Err(Error::NotFound(_))
    ));
    Ok(())
}

#[test]
fn export_observes_only_the_committed_side_of_an_import() -> Result<()> {
    let (_dir, mut writer, old) = setup()?;
    let reader = reopen(&writer)?;
    let incoming =
        new_login("https://b.test", "b", "pw", None, UrlRule::Domain).ok_or(Error::Format)?;
    let titles = || {
        reader
            .export()
            .map(|item| item.map(|item| item.title))
            .collect::<Result<Vec<_>>>()
    };
    writer.batch(|v| {
        v.trash(old.id)?;
        assert_eq!(v.import_new(vec![incoming])?.0.added, 1);
        assert_eq!(titles()?, ["a.test"]);
        Ok(())
    })?;
    assert_eq!(titles()?, ["b.test"]);
    Ok(())
}
