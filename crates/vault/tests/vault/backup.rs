//! Backup and restore of a vault file (`docs/product/sync.md` § Backup).

use rs_pass_model::{Item, ItemId, ItemKind, Note, SecretText, Timestamp, VaultId};
use rs_pass_vault::{Error, Result, Scope, SyncMethod, Vault, backup, before_restore, restore};
use secrecy::SecretString;

fn io(e: impl std::fmt::Display) -> Error {
    Error::KeyStore(e.to_string())
}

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
            body: SecretText::from(title.to_owned()),
        }),
    }
}

fn titles(v: &Vault) -> Result<Vec<String>> {
    let mut t: Vec<_> = v.list(Scope::All)?.into_iter().map(|i| i.title).collect();
    t.sort();
    Ok(t)
}

#[test]
fn restored_backup_gets_later_changes_back_from_sync() -> Result<()> {
    let dir = tempfile::tempdir().map_err(io)?;
    let (path, copy) = (
        dir.path().join("v.rspass"),
        dir.path().join("backup.rspass"),
    );
    let folder = dir.path().join("sync");
    std::fs::create_dir_all(&folder).map_err(io)?;
    let password = SecretString::from("pw");
    let (mut vault, kit) = Vault::create_for_tests(&path, &password)?;
    vault.sync_attach(&folder)?;
    vault.put(note(vault.id(), "before"))?;
    vault.sync_now()?;
    assert_eq!(backup(&path, &copy)?.id, vault.id());
    assert!(matches!(backup(&path, &copy), Err(Error::Exists(_))));
    vault.put(note(vault.id(), "after"))?;
    vault.sync_now()?;
    drop(vault);

    restore(&copy, &path)?;
    assert!(before_restore(&path).exists(), "replaced file kept");
    let mut vault = Vault::unlock(&path, &password, &kit.secret_key)?;
    assert_eq!(titles(&vault)?, ["before"]);
    assert_eq!(vault.restore_pending()?, [SyncMethod::Folder]);
    vault.sync_now()?;
    assert_eq!(vault.restore_pending()?, Vec::<SyncMethod>::new());
    assert_eq!(titles(&vault)?, ["after", "before"]);
    assert_eq!(vault.sync_now()?.pushed, 0);
    Ok(())
}

#[cfg(unix)]
#[test]
fn backup_resolves_parent_links_only() -> Result<(), Box<dyn std::error::Error>> {
    use std::os::unix::fs::symlink;

    let dir = tempfile::tempdir()?;
    let source = dir.path().join("vault.rspass");
    let (vault, _) = Vault::create_for_tests(&source, &SecretString::from("pw"))?;
    let alias = dir.path().join("alias");
    symlink(dir.path(), &alias)?;
    let target = alias.join("backup.rspass");
    let copy = backup(&source, &target)?;
    assert_eq!(copy.path, target);
    assert_eq!(Vault::peek(&target)?.id, vault.id());
    let saved = std::fs::read(&target)?;
    assert!(matches!(backup(&source, &target), Err(Error::Exists(_))));
    assert_eq!(std::fs::read(&target)?, saved);

    let missing = dir.path().join("missing");
    let link = alias.join("link");
    symlink(&missing, &link)?;
    assert!(matches!(backup(&source, &link), Err(Error::Exists(p)) if p == link));
    assert!(!missing.try_exists()?);
    Ok(())
}

#[test]
fn restore_requires_a_separate_copy_of_the_same_vault() -> Result<()> {
    let dir = tempfile::tempdir().map_err(io)?;
    let password = SecretString::from("pw");
    let (a, b) = (dir.path().join("a.rspass"), dir.path().join("b.rspass"));
    Vault::create_for_tests(&a, &password)?;
    Vault::create_for_tests(&b, &password)?;
    let before = std::fs::read(&a).map_err(io)?;
    assert!(matches!(restore(&b, &a), Err(Error::Format)));
    assert!(matches!(restore(&a, &a), Err(Error::Format)));
    assert!(!before_restore(&a).exists());
    assert_eq!(std::fs::read(&a).map_err(io)?, before);
    Ok(())
}

#[test]
fn v1_backup_and_restore_leave_v2_untouched() -> Result<(), Box<dyn std::error::Error>> {
    use std::fs;

    use rs_pass_crypto::{SuggestKey, SymmetricKey as _};
    use rs_pass_vault::{LocalVaultV2, LockedVault, vault_path_in, vaults_in};

    let dir = tempfile::tempdir()?;
    let data = dir.path();
    let password = SecretString::from("synthetic");
    let primary = data.join("vault.rspass");
    let (personal, kit) = Vault::create_for_tests(&primary, &password)?;
    let mut work = personal.create_vault(personal.kek(), data, "Work")?;
    let path = vault_path_in(data, work.id());
    let other = data.join("vaults/notes.rspass");
    let (mut local, original) = LocalVaultV2::create_for_tests(&other, &password)?;
    let private = note(local.id(), "separate");
    let id = private.id;
    local.put(private)?;
    drop(local);
    let bytes = fs::read(&other)?;

    work.put(note(work.id(), "before"))?;
    let key = SuggestKey::generate()?;
    work.store_locked_index(data, &key)?;
    assert_eq!(
        vaults_in(data)?,
        [Vault::peek(&primary)?, Vault::peek(&path)?]
    );
    assert!(matches!(Vault::peek_id(&other), Err(Error::NewerFormat)));
    assert!(matches!(Vault::peek(&other), Err(Error::NewerFormat)));
    assert_eq!(LockedVault::open(&path, data, &key)?.id(), work.id());
    assert!(matches!(
        LockedVault::open(&other, data, &key),
        Err(Error::NewerFormat)
    ));

    let copy = data.join("backup.rspass");
    assert!(matches!(backup(&other, &copy), Err(Error::NewerFormat)));
    assert!(matches!(backup(&path, &other), Err(Error::Exists(_))));
    let saved = backup(&path, &copy)?;
    work.put(note(work.id(), "after"))?;
    drop(work);
    assert!(matches!(restore(&other, &path), Err(Error::NewerFormat)));
    assert!(matches!(restore(&copy, &other), Err(Error::NewerFormat)));
    assert!(!before_restore(&other).try_exists()?);
    saved.restore_with_key(&path, personal.kek())?;
    let restored = Vault::unlock(&path, &password, &kit.secret_key)?;
    assert_eq!(titles(&restored)?, ["before"]);

    assert!(
        bytes == fs::read(&other)?,
        "V1 changed the separate V2 file"
    );
    let local = LocalVaultV2::unlock(&other, &password, &original.secret_key, &original.pin)?;
    assert_eq!(local.get(id)?.title, "separate");
    Ok(())
}
