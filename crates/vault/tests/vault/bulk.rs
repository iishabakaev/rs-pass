//! List tools: batch changes, bulk move, duplicate, item times, last used on this device.

use rs_pass_model::{Item, ItemId, ItemKind, Login, Passkey, SecretBytes, SecretText, Timestamp};
use rs_pass_vault::{BatchOp, Error, Result, Scope, Vault};
use secrecy::SecretString;

fn vault() -> Result<(tempfile::TempDir, Vault)> {
    let dir = tempfile::tempdir().map_err(|e| Error::KeyStore(e.to_string()))?;
    let (vault, _) = Vault::create_for_tests(
        &dir.path().join("vault.rspass"),
        &SecretString::from("correct horse"),
    )?;
    Ok((dir, vault))
}

fn login(vault: &Vault, title: &str) -> Item {
    Item {
        id: ItemId::new_random(),
        vault_id: vault.id(),
        title: title.into(),
        tags: vec!["work".into()],
        favorite: false,
        notes: None,
        custom: Vec::new(),
        created: Timestamp(1),
        modified: Timestamp(1),
        deleted_at: None,
        attachments: rs_pass_model::Attachments::default(),
        kind: ItemKind::Login(Login {
            password: Some(SecretText::from("pw".to_owned())),
            ..Login::default()
        }),
    }
}

fn put(vault: &mut Vault, title: &str) -> Result<ItemId> {
    let item = login(vault, title);
    let id = item.id;
    vault.put(item)?;
    Ok(id)
}

#[test]
fn batch_applies_to_all_and_skips_unchanged() -> Result<()> {
    let (_dir, mut vault) = vault()?;
    let a = put(&mut vault, "a")?;
    let b = put(&mut vault, "b")?;
    assert_eq!(
        vault.apply_batch(&[a, b], &BatchOp::AddTag(" home ".into()))?,
        2
    );
    assert_eq!(
        vault.apply_batch(&[a, b], &BatchOp::AddTag("home".into()))?,
        0
    );
    assert_eq!(vault.get(a)?.tags, ["work", "home"]);
    assert_eq!(
        vault.apply_batch(&[a], &BatchOp::RemoveTag("work".into()))?,
        1
    );
    assert_eq!(vault.get(a)?.tags, ["home"]);

    assert_eq!(vault.apply_batch(&[a, b], &BatchOp::SetFavorite(true))?, 2);
    assert!(vault.get(b)?.favorite);
    let versions = vault.history(b)?.len();
    assert_eq!(vault.apply_batch(&[b], &BatchOp::SetFavorite(true))?, 0);
    assert_eq!(vault.history(b)?.len(), versions, "no revision for a no-op");

    assert_eq!(vault.apply_batch(&[a, b], &BatchOp::Trash)?, 2);
    assert_eq!(vault.list(Scope::Trash)?.len(), 2);
    assert_eq!(vault.apply_batch(&[a], &BatchOp::Restore)?, 1);
    assert_eq!(vault.apply_batch(&[a], &BatchOp::Restore)?, 0);
    assert_eq!(vault.list(Scope::Active)?.len(), 1);
    Ok(())
}

#[test]
fn batch_with_an_unknown_id_changes_nothing() -> Result<()> {
    let (_dir, mut vault) = vault()?;
    let a = put(&mut vault, "a")?;
    let err = vault.apply_batch(&[a, ItemId::new_random()], &BatchOp::Trash);
    assert!(matches!(err, Err(Error::NotFound(_))));
    assert!(vault.get(a)?.deleted_at.is_none());
    Ok(())
}

#[test]
fn purge_many_purges_trashed_items_and_skips_the_rest() -> Result<()> {
    let (_dir, mut vault) = vault()?;
    let [a, b, keep] = [
        put(&mut vault, "a")?,
        put(&mut vault, "b")?,
        put(&mut vault, "keep")?,
    ];
    vault.apply_batch(&[a, b], &BatchOp::Trash)?;
    assert_eq!(vault.purge_many(&[a, b, keep, a])?, 2);
    assert_eq!(vault.list(Scope::Trash)?.len(), 0);
    let left: Vec<ItemId> = vault.list(Scope::All)?.iter().map(|t| t.id).collect();
    assert_eq!(left, [keep]);
    assert!(matches!(vault.get(a), Err(Error::NotFound(_))));
    Ok(())
}

#[test]
fn purge_many_with_an_unknown_id_purges_nothing() -> Result<()> {
    let (_dir, mut vault) = vault()?;
    let a = put(&mut vault, "a")?;
    vault.trash(a)?;
    let err = vault.purge_many(&[a, ItemId::new_random()]);
    assert!(matches!(err, Err(Error::NotFound(_))));
    assert_eq!(vault.list(Scope::Trash)?.len(), 1);
    Ok(())
}

#[test]
fn move_items_moves_all_with_history() -> Result<()> {
    let (dir, mut personal) = vault()?;
    let mut work = personal.create_vault(personal.kek(), dir.path(), "Work")?;
    let a = put(&mut personal, "a")?;
    let b = put(&mut personal, "b")?;
    personal.apply_batch(&[a], &BatchOp::SetFavorite(true))?;

    let moved = personal.move_items(&[a, b], &mut work)?;
    assert_eq!(moved, [a, b]);
    assert_eq!(personal.list(Scope::All)?.len(), 0);
    assert_eq!(work.list(Scope::Active)?.len(), 2);
    assert_eq!(work.history(a)?.len(), 1);

    let err = work.move_items(&[a, ItemId::new_random()], &mut personal);
    assert!(matches!(err, Err(Error::NotFound(_))));
    assert_eq!(work.list(Scope::Active)?.len(), 2, "nothing moved");
    Ok(())
}

#[test]
fn duplicate_copies_fields_but_not_history_or_passkeys() -> Result<()> {
    let (_dir, mut vault) = vault()?;
    let mut item = login(&vault, "Mail");
    if let ItemKind::Login(l) = &mut item.kind {
        l.passkeys.push(Passkey {
            rp_id: "mail.example".into(),
            user_handle: vec![1; 8],
            user_name: "me".into(),
            user_display_name: None,
            credential_id: vec![2; 16],
            private_key: SecretBytes::from(vec![3; 32]),
            sign_count: 0,
            created: Timestamp(2),
            discoverable: true,
        });
    }
    let id = item.id;
    vault.put(item.clone())?;
    if let ItemKind::Login(l) = &mut item.kind {
        l.password = Some(SecretText::from("newer".to_owned()));
    }
    vault.put(item)?;

    let copy = vault.duplicate(id, "Copy of Mail".into())?;
    assert_ne!(copy, id);
    let stored = vault.get(copy)?;
    assert_eq!(stored.title, "Copy of Mail");
    assert_eq!(stored.tags, ["work"]);
    let ItemKind::Login(l) = stored.kind else {
        panic!("not a login");
    };
    assert_eq!(l.password.as_ref().map(SecretText::expose), Some("newer"));
    assert_eq!(l.passkeys.len(), 0);
    assert_eq!(l.password_history.len(), 0);
    assert_eq!(vault.history(copy)?.len(), 0);
    Ok(())
}

#[test]
fn times_follow_writes() -> Result<()> {
    let (_dir, mut vault) = vault()?;
    let a = put(&mut vault, "a")?;
    let first = vault.times()?[&a];
    assert_eq!(first.created, Timestamp(1));
    assert!(first.modified.0 > 1, "the vault sets modified");
    vault.apply_batch(&[a], &BatchOp::SetFavorite(true))?;
    let later = vault.times()?[&a];
    assert_eq!(later.created, first.created);
    assert!(later.modified >= first.modified);
    let b = put(&mut vault, "b")?;
    assert_eq!(vault.times()?.len(), 2);
    vault.apply_batch(&[b], &BatchOp::Trash)?;
    vault.purge(b)?;
    assert!(!vault.times()?.contains_key(&b));
    Ok(())
}

/// Enough items that unlock, the first `times` and export open records on several threads.
#[test]
fn many_items_open_with_their_times_and_export_in_order() -> Result<()> {
    let dir = tempfile::tempdir().map_err(|e| Error::KeyStore(e.to_string()))?;
    let path = dir.path().join("vault.rspass");
    let password = SecretString::from("correct horse");
    let (mut vault, kit) = Vault::create_for_tests(&path, &password)?;
    let items: Vec<Item> = (0..1500)
        .map(|i| Item {
            created: Timestamp(i),
            ..login(&vault, &format!("item {i:04}"))
        })
        .collect();
    vault.import(items)?;
    drop(vault);
    let mut vault = Vault::unlock(&path, &password, &kit.secret_key)?;
    let list = vault.list(Scope::Active)?;
    assert_eq!(list.len(), 1500);
    assert_eq!(list[42].title, "item 0042");
    let edited = put(&mut vault, "new")?;
    let times = vault.times()?;
    assert_eq!(times.len(), 1501);
    for (i, tier) in list.iter().enumerate() {
        assert_eq!(
            times[&tier.id].created,
            Timestamp(i64::try_from(i).unwrap_or(0))
        );
    }
    assert!(times[&edited].modified.0 > 1);
    vault.trash(edited)?;
    let exported = vault.export().collect::<Result<Vec<_>>>()?;
    let titles: Vec<&str> = exported.iter().map(|i| i.title.as_str()).collect();
    let listed: Vec<&str> = list.iter().map(|t| t.title.as_str()).collect();
    assert_eq!(titles, listed);
    let trashed = vault.items(Scope::Trash)?;
    assert_eq!(trashed.len(), 1);
    assert_eq!(trashed[0].id, edited);
    Ok(())
}

#[test]
fn last_used_is_local_and_drops_purged_items() -> Result<()> {
    let (dir, mut vault) = vault()?;
    let a = put(&mut vault, "a")?;
    let b = put(&mut vault, "b")?;
    vault.mark_used(a, Timestamp(10))?;
    vault.mark_used(b, Timestamp(20))?;
    vault.mark_used(a, Timestamp(30))?;
    let used = vault.last_used()?;
    assert_eq!(used.get(&a), Some(&Timestamp(30)));
    assert_eq!(used.get(&b), Some(&Timestamp(20)));
    let records: i64 = rusqlite::Connection::open(dir.path().join("vault.rspass"))?.query_row(
        "SELECT count(*) FROM records",
        [],
        |r| r.get(0),
    )?;
    assert_eq!(records, 2, "uses write no records");
    vault.trash(b)?;
    vault.purge(b)?;
    assert!(!vault.last_used()?.contains_key(&b));
    Ok(())
}

#[test]
fn stale_trash_selection_preserves_restored_and_retrashed_history() -> Result<()> {
    let (dir, mut writer) = vault()?;
    let path = dir.path().join("vault.rspass");
    let folder = dir.path().join("sync");
    std::fs::create_dir(&folder).map_err(|e| Error::KeyStore(e.to_string()))?;
    writer.sync_attach(&folder)?;
    let id = put(&mut writer, "old")?;
    let mut item = writer.get(id)?;
    item.title = "new".into();
    writer.put(item)?;
    writer.trash(id)?;
    writer.sync_now()?;
    let old = writer.get(id)?.deleted_at.expect("in trash");
    let mut single = Vault::unlock_with_key(&path, writer.kek())?;
    let mut selection = Vault::unlock_with_key(&path, writer.kek())?;
    let mut automatic = Vault::unlock_with_key(&path, writer.kek())?;
    writer.restore(id)?;
    assert!(matches!(single.purge(id), Err(Error::NotTrashed(i)) if i == id));
    assert_eq!(selection.purge_many(&[id])?, 0);
    writer.trash(id)?;
    let fresh = writer.get(id)?.deleted_at.expect("retrashed");
    assert!(fresh > old);
    assert_eq!(
        automatic.purge_expired(Timestamp(fresh.0 + 30 * 86_400_000))?,
        0
    );
    let mut reopened = Vault::unlock_with_key(&path, writer.kek())?;
    reopened.sync_now()?;
    assert_eq!(reopened.get(id)?.deleted_at, Some(fresh));
    assert_eq!(reopened.history(id)?[0].item.title, "old");
    Ok(())
}

#[test]
fn failed_second_insert_rolls_back_index_and_file_before_retry() -> Result<()> {
    let (dir, mut source) = vault()?;
    let (other, mut target) = vault()?;
    let path = other.path().join("vault.rspass");
    let id = put(&mut source, "old")?;
    let mut item = source.get(id)?;
    item.title = "latest".into();
    source.put(item)?;
    let conn = rusqlite::Connection::open(&path)?;
    conn.execute_batch(
        "CREATE TRIGGER stop_second BEFORE INSERT ON records
        WHEN (SELECT count(*) FROM records) = 1 BEGIN SELECT RAISE(ABORT, 'stop'); END;",
    )?;
    assert!(matches!(
        source.move_item(id, &mut target),
        Err(Error::Storage(_))
    ));
    assert_eq!(target.list(Scope::All)?.len(), 0);
    assert_eq!(source.get(id)?.title, "latest");
    conn.execute_batch("DROP TRIGGER stop_second")?;

    let mut reopened = Vault::unlock_with_key(&path, target.kek())?;
    let mut original = Vault::unlock_with_key(&dir.path().join("vault.rspass"), source.kek())?;
    assert_eq!(reopened.list(Scope::All)?.len(), 0);
    assert_eq!(original.history(id)?.len(), 1);
    original.move_item(id, &mut reopened)?;
    assert_eq!(reopened.get(id)?.title, "latest");
    assert_eq!(reopened.history(id)?.len(), 1);
    assert_eq!(original.list(Scope::All)?.len(), 0);
    Ok(())
}

#[test]
fn bulk_conflict_preserves_unrelated_target_and_rolls_back_first_copy() -> Result<()> {
    let (_dir, mut source) = vault()?;
    let (_other, mut target) = vault()?;
    let first = put(&mut source, "first")?;
    let second = put(&mut source, "second")?;
    let mut unrelated = login(&target, "unrelated");
    unrelated.id = second;
    target.put(unrelated)?;
    assert!(matches!(
        source.move_items(&[first, second], &mut target),
        Err(Error::ItemExists(i)) if i == second
    ));
    assert_eq!(source.list(Scope::All)?.len(), 2);
    assert_eq!(target.list(Scope::All)?.len(), 1);
    assert_eq!(target.get(second)?.title, "unrelated");
    source.move_item(first, &mut target)?;
    assert_eq!(target.get(first)?.title, "first");
    Ok(())
}

#[test]
fn stale_bulk_checks_each_stored_version_even_for_skips() -> Result<()> {
    let (dir, mut stale) = vault()?;
    let a = put(&mut stale, "a")?;
    let b = put(&mut stale, "b")?;
    let path = dir.path().join("vault.rspass");
    let favorite = BatchOp::SetFavorite(true);
    stale.apply_batch(&[a], &favorite)?;
    let mut writer = Vault::unlock_with_key(&path, stale.kek())?;
    writer.apply_batch(&[a], &BatchOp::SetFavorite(false))?;
    assert_eq!(stale.apply_batch(&[a, b, a], &favorite)?, 2);

    let tag = BatchOp::AddTag("home".into());
    writer.apply_batch(&[a], &tag)?;
    let revisions = writer.history(a)?.len();
    assert_eq!(stale.apply_batch(&[a, a], &tag)?, 0);
    assert_eq!(stale.tier(a).ok_or(Error::Format)?.tags, ["work", "home"]);
    assert_eq!(stale.get(a)?.tags, ["work", "home"]);
    assert_eq!(stale.history(a)?.len(), revisions);

    writer.trash(a)?;
    writer.purge(a)?;
    writer.apply_batch(&[b], &BatchOp::SetFavorite(false))?;
    let revisions = writer.history(b)?.len();
    assert!(matches!(stale.apply_batch(&[b, a], &favorite), Err(Error::NotFound(id)) if id == a));
    let reopened = Vault::unlock_with_key(&path, stale.kek())?;
    assert!(!reopened.get(b)?.favorite);
    assert_eq!(reopened.history(b)?.len(), revisions);
    assert!(!stale.has_item(a));
    Ok(())
}
