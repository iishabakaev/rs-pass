//! Several vaults of one account (`docs/tech/sharing.md` § Accounts and vault files).

use rs_pass_model::{Item, ItemId, ItemKind, Note, SecretText, Timestamp, VaultId};
use rs_pass_vault::{
    Error, Result, Scope, Vault, find_vault_in, folder_vaults, vault_path_in, vaults_in,
};
use secrecy::SecretString;

mod local_v2;

fn note(vault: VaultId, title: &str) -> Item {
    Item {
        id: ItemId::new_random(),
        vault_id: vault,
        title: title.into(),
        tags: Vec::new(),
        favorite: false,
        notes: None,
        custom: Vec::new(),
        created: Timestamp(1),
        modified: Timestamp(1),
        deleted_at: None,
        attachments: rs_pass_model::Attachments::default(),
        kind: ItemKind::Note(Note {
            body: SecretText::from("body".to_owned()),
        }),
    }
}

#[test]
fn second_vault_opens_with_same_password_and_secret_key() -> Result<()> {
    let dir = tempfile::tempdir().map_err(|e| Error::KeyStore(e.to_string()))?;
    let password = SecretString::from("correct horse");
    let personal_path = dir.path().join("vault.rspass");
    let (mut personal, kit) = Vault::create_for_tests(&personal_path, &password)?;
    personal.put(note(personal.id(), "private"))?;

    let kek = Vault::unlock_key(&personal_path, &password, &kit.secret_key)?;
    let mut work = personal.create_vault(&kek, dir.path(), "Work")?;
    let work_path = vault_path_in(dir.path(), work.id());
    assert_ne!(work.id(), personal.id());
    work.put(note(work.id(), "shared notes"))?;
    drop(work);

    let reopened = Vault::unlock(&work_path, &password, &kit.secret_key)?;
    let titles: Vec<_> = reopened
        .list(Scope::All)?
        .into_iter()
        .map(|t| t.title)
        .collect();
    assert_eq!(titles, ["shared notes"]);
    assert_eq!(personal.list(Scope::All)?.len(), 1);

    let listed = vaults_in(dir.path())?;
    let names: Vec<_> = listed.iter().map(|v| v.name.as_str()).collect();
    assert_eq!(names, ["Personal", "Work"]);
    let found = find_vault_in(dir.path(), "work")?.map(|v| v.id);
    assert_eq!(found, Some(reopened.id()));
    let prefix = &reopened.id().to_string()[..6];
    assert_eq!(
        find_vault_in(dir.path(), prefix)?.map(|v| v.path),
        Some(work_path)
    );
    Ok(())
}

#[test]
fn find_vault_refuses_a_name_several_vaults_have() -> Result<()> {
    let dir = tempfile::tempdir().map_err(|e| Error::KeyStore(e.to_string()))?;
    let password = SecretString::from("correct horse");
    let personal_path = dir.path().join("vault.rspass");
    let (personal, kit) = Vault::create_for_tests(&personal_path, &password)?;
    let kek = Vault::unlock_key(&personal_path, &password, &kit.secret_key)?;
    let a = personal.create_vault(&kek, dir.path(), "Work")?.id();
    let b = personal.create_vault(&kek, dir.path(), "work")?.id();
    match find_vault_in(dir.path(), "Work") {
        Err(Error::AmbiguousVault { name, mut ids }) => {
            ids.sort();
            let mut expected = vec![a, b];
            expected.sort();
            assert_eq!((name.as_str(), ids), ("Work", expected));
        }
        other => panic!("expected AmbiguousVault, got {other:?}"),
    }
    let prefix = &a.to_string()[..8];
    assert_eq!(find_vault_in(dir.path(), prefix)?.map(|v| v.id), Some(a));
    Ok(())
}

#[test]
fn kek_of_another_account_cannot_create_a_vault() -> Result<()> {
    let dir = tempfile::tempdir().map_err(|e| Error::KeyStore(e.to_string()))?;
    let password = SecretString::from("correct horse");
    let (mine, _) = Vault::create_for_tests(&dir.path().join("a.rspass"), &password)?;
    let other_path = dir.path().join("b.rspass");
    let (_, other_kit) = Vault::create_for_tests(&other_path, &password)?;
    let foreign = Vault::unlock_key(&other_path, &password, &other_kit.secret_key)?;
    assert!(matches!(
        mine.create_vault(&foreign, dir.path(), "x"),
        Err(Error::Unlock)
    ));
    Ok(())
}

#[test]
fn item_moves_with_history_and_kek_comes_with_the_session() -> Result<()> {
    let dir = tempfile::tempdir().map_err(|e| Error::KeyStore(e.to_string()))?;
    let password = SecretString::from("correct horse");
    let (mut personal, kit) = Vault::create_for_tests(&dir.path().join("vault.rspass"), &password)?;
    let kek = rs_pass_crypto::Kek::from_bytes(&personal.kek().to_bytes());
    let mut work = personal.create_vault(&kek, dir.path(), "Work")?;
    let mut item = note(personal.id(), "v1");
    let id = item.id;
    personal.put(item.clone())?;
    item.title = "v2".into();
    personal.put(item.clone())?;
    item.title = "v3".into();
    personal.put(item)?;

    assert_eq!(personal.move_item(id, &mut work)?, id);
    assert!(matches!(personal.get(id), Err(Error::NotFound(_))));
    assert_eq!(work.get(id)?.title, "v3");
    assert_eq!(work.get(id)?.vault_id, work.id());
    let earlier: Vec<_> = work
        .history(id)?
        .into_iter()
        .map(|r| r.item.title)
        .collect();
    assert_eq!(earlier, ["v2", "v1"]);
    let work_path = vault_path_in(dir.path(), work.id());
    drop(work);
    let mut work = Vault::unlock(&work_path, &password, &kit.secret_key)?;
    assert_eq!(work.get(id)?.title, "v3");
    // Back: the personal vault purged `id` when it moved out, so it gets a new id.
    let back = work.move_item(id, &mut personal)?;
    assert_ne!(back, id);
    assert_eq!(personal.get(back)?.title, "v3");
    assert_eq!(personal.history(back)?.len(), 2);
    assert!(matches!(
        work.move_item(id, &mut personal),
        Err(Error::NotFound(_))
    ));
    Ok(())
}

#[test]
fn second_device_joins_an_own_unshared_vault_with_the_kek() -> Result<()> {
    let dir = tempfile::tempdir().map_err(|e| Error::KeyStore(e.to_string()))?;
    let password = SecretString::from("correct horse");
    let folder = dir.path().join("shared");
    std::fs::create_dir_all(&folder).map_err(|e| Error::KeyStore(e.to_string()))?;
    let (a_dir, b_dir) = (dir.path().join("a"), dir.path().join("b"));
    for d in [&a_dir, &b_dir] {
        std::fs::create_dir_all(d).map_err(|e| Error::KeyStore(e.to_string()))?;
    }
    let (mut personal, kit) = Vault::create_for_tests(&a_dir.join("vault.rspass"), &password)?;
    personal.sync_attach(&folder)?;
    personal.sync_now()?;
    let kek = rs_pass_crypto::Kek::from_bytes(&personal.kek().to_bytes());
    let mut work = personal.create_vault(&kek, &a_dir, "Work")?;
    work.put(note(work.id(), "jira"))?;
    work.sync_attach(&folder)?;
    work.sync_now()?;

    let b_personal = Vault::join(
        &folder.join(personal.id().to_string()),
        &b_dir.join("vault.rspass"),
        &password,
        &kit.secret_key,
    )?;
    let b_work = b_personal.join_shared(
        b_personal.kek(),
        &folder.join(work.id().to_string()),
        &vault_path_in(&b_dir, work.id()),
    )?;
    assert_eq!(b_work.id(), work.id());
    assert_eq!(
        b_work
            .get(
                b_work
                    .list(Scope::All)?
                    .first()
                    .map(|i| i.id)
                    .ok_or(Error::Format)?
            )?
            .title,
        "jira"
    );
    Ok(())
}

/// Two vaults of one account in one sync folder: each stays under its own `<vault_id>/`, and
/// changes never cross between them on any device.
#[test]
fn vaults_sharing_a_folder_keep_their_logs_and_items_apart() -> Result<()> {
    let dir = tempfile::tempdir().map_err(|e| Error::KeyStore(e.to_string()))?;
    let io = |e: std::io::Error| Error::KeyStore(e.to_string());
    let password = SecretString::from("correct horse");
    let folder = dir.path().join("shared");
    let (a_dir, b_dir) = (dir.path().join("a"), dir.path().join("b"));
    for d in [&folder, &a_dir, &b_dir] {
        std::fs::create_dir_all(d).map_err(io)?;
    }
    let (mut personal, kit) = Vault::create_for_tests(&a_dir.join("vault.rspass"), &password)?;
    let kek = rs_pass_crypto::Kek::from_bytes(&personal.kek().to_bytes());
    let mut work = personal.create_vault(&kek, &a_dir, "Work")?;
    personal.put(note(personal.id(), "bank"))?;
    work.put(note(work.id(), "jira"))?;
    for v in [&mut personal, &mut work] {
        v.sync_attach(&folder)?;
        v.sync_now()?;
    }
    let mut subdirs: Vec<String> = std::fs::read_dir(&folder)
        .map_err(io)?
        .filter_map(|e| e.ok()?.file_name().into_string().ok())
        .collect();
    subdirs.sort();
    let mut ids = vec![personal.id().to_string(), work.id().to_string()];
    ids.sort();
    assert_eq!(subdirs, ids);

    let b_path = b_dir.join("vault.rspass");
    assert!(matches!(
        Vault::join(&folder, &b_path, &password, &kit.secret_key),
        Err(Error::FolderVaults(2))
    ));
    let mut b_personal = Vault::join(
        &folder.join(personal.id().to_string()),
        &b_path,
        &password,
        &kit.secret_key,
    )?;
    let mut b_work = b_personal.join_shared(
        b_personal.kek(),
        &folder.join(work.id().to_string()),
        &vault_path_in(&b_dir, work.id()),
    )?;
    let titles = |v: &Vault| -> Result<Vec<String>> {
        let mut t: Vec<String> = v.list(Scope::All)?.into_iter().map(|i| i.title).collect();
        t.sort();
        Ok(t)
    };
    assert_eq!(titles(&b_personal)?, ["bank"]);
    assert_eq!(titles(&b_work)?, ["jira"]);

    b_work.put(note(b_work.id(), "wiki"))?;
    b_work.sync_now()?;
    b_personal.sync_now()?;
    assert_eq!(personal.sync_now()?.pulled, 0);
    assert_eq!(work.sync_now()?.pulled, 1);
    assert_eq!(titles(&personal)?, ["bank"]);
    assert_eq!(titles(&work)?, ["jira", "wiki"]);
    Ok(())
}

/// A new device joins every vault of a folder: the first of its own account opens with the
/// password and Secret Key, the rest with the account key; another account's vault does not.
#[test]
fn new_device_joins_every_vault_of_its_account_from_one_folder() -> Result<()> {
    let dir = tempfile::tempdir().map_err(|e| Error::KeyStore(e.to_string()))?;
    let io = |e: std::io::Error| Error::KeyStore(e.to_string());
    let password = SecretString::from("correct horse");
    let folder = dir.path().join("shared");
    let (a_dir, b_dir) = (dir.path().join("a"), dir.path().join("b"));
    for d in [&folder, &a_dir, &b_dir] {
        std::fs::create_dir_all(d).map_err(io)?;
    }
    let (mut personal, kit) = Vault::create_for_tests(&a_dir.join("vault.rspass"), &password)?;
    let kek = rs_pass_crypto::Kek::from_bytes(&personal.kek().to_bytes());
    let mut work = personal.create_vault(&kek, &a_dir, "Work")?;
    let (mut stranger, _) = Vault::create_for_tests(&dir.path().join("s.rspass"), &password)?;
    for v in [&mut personal, &mut work, &mut stranger] {
        v.put(note(v.id(), "item"))?;
        v.sync_attach(&folder)?;
        v.sync_now()?;
    }
    let mut mine = [personal.id(), work.id()];
    mine.sort();
    let all: Vec<VaultId> = folder_vaults(&folder)?
        .into_iter()
        .map(|(id, _)| id)
        .collect();
    let mut expected = vec![personal.id(), work.id(), stranger.id()];
    expected.sort();
    assert_eq!(all, expected, "sorted by id");
    assert_eq!(
        folder_vaults(&folder.join(work.id().to_string()))?,
        [(work.id(), folder.join(work.id().to_string()))],
        "one vault's directory"
    );

    let wrong = SecretString::from("wrong");
    let b_path = b_dir.join("vault.rspass");
    assert!(matches!(
        Vault::join_any(&folder, &b_path, &wrong, &kit.secret_key),
        Err(Error::Unlock)
    ));
    let first = Vault::join_any(&folder, &b_path, &password, &kit.secret_key)?;
    assert_eq!(first.id(), mine[0], "the first own vault by id");
    let mut joined = Vec::new();
    for (id, dir) in folder_vaults(&folder)? {
        if id == first.id() {
            continue;
        }
        match first.join_shared(first.kek(), &dir, &vault_path_in(&b_dir, id)) {
            Ok(v) => joined.push(v.id()),
            Err(Error::NotMember) => assert_eq!(id, stranger.id()),
            Err(e) => return Err(e),
        }
    }
    assert_eq!(joined, [mine[1]]);
    Ok(())
}

#[test]
fn local_blobs_stay_encrypted_on_this_device_and_survive_rekey() -> Result<()> {
    let dir = tempfile::tempdir().map_err(|e| Error::KeyStore(e.to_string()))?;
    let password = SecretString::from("correct horse");
    let path = dir.path().join("vault.rspass");
    let (mut v, kit) = Vault::create_for_tests(&path, &password)?;
    v.local_put("icon:github.com", b"png bytes")?;
    assert_eq!(
        v.local_get("icon:github.com")?.as_deref(),
        Some(b"png bytes".as_slice())
    );
    assert_eq!(v.local_get("icon:other")?, None);
    assert!(matches!(
        v.local_put("big", &vec![0; 32 * 1024 + 1]),
        Err(Error::TooLarge(_))
    ));
    drop(v);
    let raw = std::fs::read(&path).map_err(|e| Error::KeyStore(e.to_string()))?;
    assert!(
        !raw.windows(10).any(|w| w == b"github.com"),
        "name never on disk"
    );

    let kit2 =
        rs_pass_vault::rekey_account(std::slice::from_ref(&path), &password, &kit.secret_key)?.kit;
    let mut v = Vault::unlock(&path, &password, &kit2.secret_key)?;
    assert_eq!(
        v.local_get("icon:github.com")?.as_deref(),
        Some(b"png bytes".as_slice())
    );
    v.local_remove("icon:github.com")?;
    assert_eq!(v.local_get("icon:github.com")?, None);
    Ok(())
}

#[test]
fn failed_device_write_keeps_local_blobs_and_records_on_the_old_key_until_resume() -> Result<()> {
    let dir = tempfile::tempdir().map_err(|e| Error::KeyStore(e.to_string()))?;
    let password = SecretString::from("correct horse");
    let path = dir.path().join("vault.rspass");
    let (mut v, kit) = Vault::create_for_tests(&path, &password)?;
    let item = note(v.id(), "original");
    let id = item.id;
    v.put(item)?;
    v.local_put("receipt", b"before")?;
    drop(v);
    let conn = rusqlite::Connection::open(&path)?;
    conn.execute_batch(
        "CREATE TRIGGER stop_device BEFORE INSERT ON devices
         BEGIN SELECT RAISE(ABORT, 'device write'); END;",
    )?;
    let paths = std::slice::from_ref(&path);
    let failed = rs_pass_vault::rekey_account(paths, &password, &kit.secret_key)?;
    assert!(failed.switched.is_empty());
    assert_eq!(
        failed.not_rekeyed[0].stage,
        rs_pass_vault::RekeyStage::Staged
    );
    let check = |v: Vault| -> Result<()> {
        assert_eq!(v.get(id)?.title, "original");
        assert_eq!(
            v.local_get("receipt")?.as_deref(),
            Some(b"before".as_slice())
        );
        Ok(())
    };
    check(Vault::unlock(&path, &password, &kit.secret_key)?)?;
    assert!(matches!(
        Vault::unlock(&path, &password, &failed.kit.secret_key),
        Err(Error::Unlock)
    ));
    conn.execute_batch("DROP TRIGGER stop_device")?;
    drop(conn);
    let done = Vault::rekey_guarded(
        paths,
        &password,
        &kit.secret_key,
        Some(failed.kit.secret_key),
        |_| Ok(()),
        Vault::sync_now,
        |_| panic!("resume must not replace the kit"),
    )?;
    assert!(done.complete());
    check(Vault::unlock(&path, &password, &done.kit.secret_key)?)?;
    assert!(matches!(
        Vault::unlock(&path, &password, &kit.secret_key),
        Err(Error::Unlock)
    ));
    Ok(())
}

#[test]
fn deleted_vault_leaves_no_file_index_or_key_and_the_others_stay() -> Result<()> {
    use rs_pass_crypto::{SuggestKey, SymmetricKey as _};
    use rs_pass_vault::{FileSecretKeyStore, SecretKeyStore as _};

    let io = |e: std::io::Error| Error::KeyStore(e.to_string());
    let dir = tempfile::tempdir().map_err(io)?;
    let data = dir.path();
    let password = SecretString::from("correct horse");
    let (personal, kit) = Vault::create_for_tests(&data.join("vault.rspass"), &password)?;
    let kek = Vault::unlock_key(&data.join("vault.rspass"), &password, &kit.secret_key)?;
    let keys = FileSecretKeyStore::new(data.join("keys"));
    let mut work = personal.create_vault(&kek, data, "Work")?;
    let family = personal.create_vault(&kek, data, "Family")?;
    let (work_id, family_id) = (work.id(), family.id());
    for id in [work_id, family_id] {
        keys.save(id, &kit.secret_key)?;
    }
    work.guard_rollback(Box::new(FileSecretKeyStore::new(data.join("keys"))), false)?;
    work.put(note(work_id, "plans"))?;
    let suggest = SuggestKey::generate()?;
    work.store_locked_index(data, &suggest)?;
    family.store_locked_index(data, &suggest)?;
    let work_path = vault_path_in(data, work_id);
    let kept = work_path.with_extension("rspass.before-restore");
    rs_pass_vault::backup(&work_path, &kept)?;

    work.delete_local(data, Some(&keys))?;

    assert!(!work_path.exists() && !kept.exists());
    let index = |id: VaultId| data.join("locked").join(format!("{id}.index"));
    assert!(!index(work_id).exists() && index(family_id).exists());
    assert!(keys.load(work_id)?.is_none() && keys.load_head(work_id)?.is_none());
    assert!(keys.load(family_id)?.is_some());
    let names: Vec<_> = vaults_in(data)?.into_iter().map(|v| v.name).collect();
    assert_eq!(names, ["Personal", "Family"]);
    drop(family);
    assert_eq!(
        Vault::unlock_with_key(&vault_path_in(data, family_id), &kek)?.id(),
        family_id
    );
    assert!(matches!(
        personal.delete_local(data, Some(&keys)),
        Err(Error::NotDeletable)
    ));
    assert!(data.join("vault.rspass").exists());
    Ok(())
}

#[test]
fn set_aside_moves_the_account_and_moving_back_restores_it() -> Result<()> {
    let dir = tempfile::tempdir().map_err(|e| Error::KeyStore(e.to_string()))?;
    let password = SecretString::from("correct horse");
    let personal_path = dir.path().join("vault.rspass");
    let (personal, kit) = Vault::create_for_tests(&personal_path, &password)?;
    let kek = Vault::unlock_key(&personal_path, &password, &kit.secret_key)?;
    let work = personal.create_vault(&kek, dir.path(), "Work")?;
    let work_id = work.id();
    drop((personal, work));
    let settings = dir.path().join("desktop.json");
    std::fs::write(&settings, "{}").map_err(|e| Error::KeyStore(e.to_string()))?;

    let moved = rs_pass_vault::set_aside(dir.path(), &personal_path, Timestamp(42))?;
    assert_eq!(moved, dir.path().join("reset-42"));
    assert!(!personal_path.exists());
    assert_eq!(vaults_in(dir.path())?.len(), 0);
    assert!(settings.exists(), "settings stay");

    let back = |name: &str| std::fs::rename(moved.join(name), dir.path().join(name));
    back("vault.rspass")
        .and_then(|()| back("vaults"))
        .map_err(|e| Error::KeyStore(e.to_string()))?;
    Vault::unlock(&personal_path, &password, &kit.secret_key)?;
    Vault::unlock(
        &vault_path_in(dir.path(), work_id),
        &password,
        &kit.secret_key,
    )?;
    Ok(())
}

#[test]
fn rejoin_second_copy_failure_preserves_the_full_source_and_retries_once() -> Result<()> {
    let dir = tempfile::tempdir().map_err(|e| Error::KeyStore(e.to_string()))?;
    let password = SecretString::from("fixture");
    let path = dir.path().join("vault.rspass");
    let (account, kit) = Vault::create_for_tests(&path, &password)?;
    let mut source = account.create_vault(account.kek(), dir.path(), "Local")?;
    let original = vault_path_in(dir.path(), source.id());
    for name in ["one", "two", "three"] {
        let item = note(source.id(), "original");
        let id = item.id;
        source.put(item)?;
        let mut updated = source.get(id)?;
        updated.title = name.to_owned();
        source.put(updated)?;
    }
    drop(account);
    let next =
        rs_pass_vault::rekey_account(std::slice::from_ref(&path), &password, &kit.secret_key)?.kit;
    let new_account = Vault::unlock(&path, &password, &next.secret_key)?;
    let mut target = new_account.create_vault(new_account.kek(), dir.path(), "Local")?;
    let destination = vault_path_in(dir.path(), target.id());
    let conn = rusqlite::Connection::open(&destination)?;
    conn.execute_batch(
        "CREATE TRIGGER stop_second BEFORE INSERT ON records
        WHEN EXISTS (SELECT 1 FROM records WHERE item_id <> NEW.item_id)
        BEGIN SELECT RAISE(ABORT, 'second item'); END;",
    )?;
    assert!(matches!(
        source.rescue_local(&mut target),
        Err(Error::Storage(_))
    ));
    assert_eq!(target.list(Scope::All)?.len(), 0);
    drop((source, target));
    conn.execute_batch("DROP TRIGGER stop_second")?;
    drop(conn);
    let source = Vault::unlock(&original, &password, &kit.secret_key)?;
    let mut target = Vault::unlock(&destination, &password, &next.secret_key)?;
    assert_eq!(source.list(Scope::All)?.len(), 3);
    assert_eq!(target.list(Scope::All)?.len(), 0);
    source.rescue_local(&mut target)?;
    drop(target);
    let target = Vault::unlock(&destination, &password, &next.secret_key)?;
    assert_eq!(target.list(Scope::All)?.len(), 3);
    assert_eq!(vaults_in(dir.path())?.len(), 3);
    for row in source.list(Scope::All)? {
        assert_eq!(target.get(row.id)?.title, row.title);
        assert_eq!(target.history(row.id)?[0].item.title, "original");
        assert_eq!(source.history(row.id)?.len(), 1);
    }
    Ok(())
}
