use rs_pass_model::{Hlc, Item, ItemKind, Note, SecretText, Timestamp};
use rs_pass_sync_proto::ItemState;
use secrecy::SecretString;

use super::*;

fn setup() -> Result<(tempfile::TempDir, Vault, Vault, Item)> {
    let dir = tempfile::tempdir().map_err(|e| Error::KeyStore(e.to_string()))?;
    let (source, _) = Vault::create_for_tests(&dir.path().join("a"), &SecretString::from("test"))?;
    let target = source.create_vault(source.kek(), dir.path(), "other")?;
    let item = Item {
        id: ItemId::new_random(),
        vault_id: source.id(),
        title: "first".into(),
        tags: vec![],
        favorite: false,
        notes: None,
        custom: vec![],
        created: Timestamp(1),
        modified: Timestamp(1),
        deleted_at: None,
        attachments: rs_pass_model::Attachments::default(),
        kind: ItemKind::Note(Note {
            body: SecretText::from("test".to_owned()),
        }),
    };
    Ok((dir, source, target, item))
}

fn reopen(v: &Vault) -> Result<Vault> {
    Vault::unlock_with_key(v.store.path(), v.kek())
}

#[test]
fn edit_or_archival_between_copy_and_removal_cancels_both_files() -> Result<()> {
    let (_dir, mut source, mut target, mut item) = setup()?;
    let id = item.id;
    source.put(item.clone())?;
    let mut writer = reopen(&source)?;
    target.begin_write()?;
    let staged = target.stage_moves(&source, &[id])?;
    item.title = "concurrent".into();
    writer.put(item)?;
    assert!(matches!(
        source.complete_move(&mut target, &staged),
        Err(Error::Io { .. })
    ));
    assert_eq!(reopen(&source)?.get(id)?.title, "concurrent");
    assert_eq!(reopen(&target)?.records(id)?.len(), 0);

    target.begin_write()?;
    let staged = target.stage_moves(&source, &[id])?;
    crate::store::set_meta(writer.store.conn(), "archived.to", target.id().as_bytes())?;
    assert!(matches!(
        source.complete_move(&mut target, &staged),
        Err(Error::ReadOnly)
    ));
    assert_eq!(reopen(&source)?.history(id)?.len(), 1);
    assert_eq!(reopen(&target)?.records(id)?.len(), 0);
    Ok(())
}

fn block_commit(v: &Vault) -> Result<rusqlite::Connection> {
    v.store.conn().busy_timeout(std::time::Duration::ZERO)?;
    let reader = rusqlite::Connection::open(v.store.path())?;
    reader.execute_batch("BEGIN; SELECT count(*) FROM records;")?;
    Ok(reader)
}

#[test]
fn commit_failure_recovers_indexes_and_only_reuses_unchanged_copies() -> Result<()> {
    let (_dir, mut source, mut target, mut item) = setup()?;
    let id = item.id;
    source.put(item.clone())?;
    item.title = "second".into();
    source.put(item.clone())?;
    let reader = block_commit(&target)?;
    assert!(matches!(
        source.move_item(id, &mut target),
        Err(Error::Storage(_))
    ));
    drop(reader);
    assert!(source.store.conn().is_autocommit());
    assert!(target.store.conn().is_autocommit());
    assert!(target.index.get(id).is_none());
    assert_eq!(source.get(id)?.title, "second");

    let reader = block_commit(&source)?;
    assert!(matches!(
        source.move_item(id, &mut target),
        Err(Error::Storage(_))
    ));
    drop(reader);
    assert!(source.store.conn().is_autocommit());
    assert_eq!(source.get(id)?.title, "second");
    assert_eq!(target.get(id)?.title, "second");
    let mut source = reopen(&source)?;
    let mut target = reopen(&target)?;
    assert_eq!(source.move_item(id, &mut target)?, id);
    assert_eq!(target.records(id)?.len(), 2);

    item.id = ItemId::new_random();
    let other = item.id;
    source.put(item.clone())?;
    let reader = block_commit(&source)?;
    assert!(source.move_items(&[other], &mut target).is_err());
    drop(reader);
    item.title = "changed".into();
    target.put(item)?;
    assert!(matches!(
        source.move_items(&[other], &mut target),
        Err(Error::ItemExists(_))
    ));
    assert_eq!(target.get(other)?.title, "changed");
    assert_eq!(source.get(other)?.title, "second");
    Ok(())
}

#[test]
fn tied_signed_versions_restore_by_device_and_move_in_order() -> Result<()> {
    let (dir, mut source, mut target, mut item) = setup()?;
    let id = item.id;
    let (peer, _) = Vault::create_for_tests(&dir.path().join("peer"), &SecretString::from("test"))?;
    let device = peer.author.device;
    source.devices.insert(device, peer.devices[&device]);
    let hlc = Hlc::new(100, 1);
    source.store_state(hlc, &ItemState::new(item.clone(), source.stamp(hlc)))?;
    item.title = "peer".into();
    let mut author = source.author;
    author.device = device;
    let state = ItemState::new(item.clone(), peer.stamp(hlc));
    source.store.insert(&SignedRecord::seal_as(
        &source.keys,
        author,
        hlc,
        &state,
        &peer.keys.device,
    )?)?;
    item.title = "latest".into();
    source.put(item)?;
    let history = source.history_with_ids(id)?;
    assert_eq!(history.len(), 2);
    assert_ne!(history[0].0, history[1].0);
    assert!(matches!(
        source.restore_revision(id, hlc),
        Err(Error::RevisionNotFound { .. })
    ));
    for (token, r) in history {
        assert_eq!(token, format!("100.1@{}", r.device));
        source.restore_revision_from(id, hlc, Some(r.device))?;
        assert_eq!(source.get(id)?.title, r.item.title);
    }
    let before = source.history(id)?;
    let current = source.get(id)?.title;
    source.move_items(&[id], &mut target)?;
    let target = reopen(&target)?;
    let after = target.history(id)?;
    assert_eq!(target.get(id)?.title, current);
    assert!(
        before
            .iter()
            .map(|r| &r.item.title)
            .eq(after.iter().map(|r| &r.item.title))
    );
    assert!(after.windows(2).all(|pair| pair[0].hlc > pair[1].hlc));
    Ok(())
}

#[test]
fn retry_after_return_move_reuses_the_reassigned_id() -> Result<()> {
    let (_dir, mut source, mut target, item) = setup()?;
    let id = item.id;
    source.put(item)?;
    source.move_item(id, &mut target)?;
    let reader = block_commit(&target)?;
    assert!(matches!(
        target.move_item(id, &mut source),
        Err(Error::Storage(_))
    ));
    drop(reader);
    let mut source = reopen(&source)?;
    let mut target = reopen(&target)?;
    let copied = source.list(crate::Scope::All)?[0].id;
    assert_ne!(copied, id);
    assert_eq!(target.move_item(id, &mut source)?, copied);
    assert_eq!(source.list(crate::Scope::All)?.len(), 1);
    assert_eq!(target.list(crate::Scope::All)?.len(), 0);
    Ok(())
}

// A pre-retention vault can still have more rows than a new edit would retain.
fn long_history(source: &mut Vault, mut item: Item, n: u32) -> Result<()> {
    let (header, unlocked, device) =
        crate::header::Header::join_with_kek(&source.current_join()?, source.id(), source.kek())?;
    crate::store::add_device(source.store.conn(), &device)?;
    source
        .devices
        .insert(device.id, unlocked.keys.device.verifying_key());
    source.batch(|source| {
        for i in 0..n {
            let hlc = Hlc::new(100, i / 2);
            let mut author = source.author;
            let key = if i % 2 == 0 {
                &source.keys.device
            } else {
                author.device = header.device_id;
                &unlocked.keys.device
            };
            item.title = format!("version {i}");
            let stamp = rs_pass_sync_proto::Stamp {
                hlc,
                device: author.device,
            };
            let state = ItemState::new(item.clone(), stamp);
            let signed = SignedRecord::seal_as(&source.keys, author, hlc, &state, key)?;
            crate::store::insert_row(source.store.conn(), &signed)?;
        }
        source.load_index()
    })
}

#[test]
fn legacy_histories_move_in_order_and_retry_across_the_blob_limit() -> Result<()> {
    for n in [255, 256, 300] {
        let (_dir, mut source, mut target, item) = setup()?;
        let id = item.id;
        long_history(&mut source, item, n)?;
        let titles = |vault: &Vault| -> Result<Vec<String>> {
            let mut all = vec![vault.get(id)?.title];
            all.extend(vault.history(id)?.into_iter().map(|r| r.item.title));
            Ok(all)
        };
        let expected = titles(&source)?;
        assert_eq!(expected.len(), n as usize);
        let reader = block_commit(&source)?;
        let failed = source.move_item(id, &mut target);
        drop(reader);
        assert!(matches!(failed, Err(Error::Storage(_))), "{n}: {failed:?}");
        let mut source = reopen(&source)?;
        let mut target = reopen(&target)?;
        assert_eq!(titles(&target)?, expected);
        assert_eq!(titles(&source)?, expected);
        let name = format!("move/{}/{id}", source.id());
        let continuation = format!("{name}/1");
        if n == 255 {
            let mut old = id.as_bytes().to_vec();
            for record in source.records(id)?.into_iter().chain(target.records(id)?) {
                old.extend_from_slice(&record.signature.to_bytes());
            }
            assert_eq!(target.local_get(&name)?.as_ref(), Some(&old));
            target.local_put(&name, &old)?;
        } else {
            let page = target.local_get(&continuation)?.ok_or(Error::Format)?;
            target.local_remove(&continuation)?;
            assert!(matches!(
                source.move_item(id, &mut target),
                Err(Error::ItemExists(_))
            ));
            target.local_put(&continuation, &page)?;
        }
        assert_eq!(source.move_item(id, &mut target)?, id);
        assert!(target.local_get(&name)?.is_none());
        assert!(target.local_get(&continuation)?.is_none());
        assert_eq!(titles(&reopen(&target)?)?, expected);
        assert!(reopen(&source)?.records(id)?[0].record.deleted);
    }
    Ok(())
}

#[test]
fn retry_checks_both_histories_even_when_row_counts_stay_the_same() -> Result<()> {
    for edit_source in [true, false] {
        let (_dir, mut source, mut target, mut item) = setup()?;
        let id = item.id;
        // Fill the retention window. The next edit replaces the oldest row.
        for i in 0..32 {
            item.title = format!("edit {i}");
            source.put(item.clone())?;
        }
        let reader = block_commit(&source)?;
        assert!(matches!(
            source.move_item(id, &mut target),
            Err(Error::Storage(_))
        ));
        drop(reader);
        let mut source = reopen(&source)?;
        let mut target = reopen(&target)?;
        let changed = if edit_source {
            &mut source
        } else {
            &mut target
        };
        changed.put(item)?;
        assert_eq!(source.records(id)?.len(), target.records(id)?.len());
        assert!(matches!(
            source.move_item(id, &mut target),
            Err(Error::ItemExists(_))
        ));
        assert_eq!(source.records(id)?.len(), 32);
        assert_eq!(target.records(id)?.len(), 32);
    }
    Ok(())
}
