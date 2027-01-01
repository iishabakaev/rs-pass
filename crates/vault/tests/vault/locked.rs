//! Locked index: suggestions from index tiers with the device suggest key only.

use std::path::PathBuf;

use rs_pass_crypto::{SuggestKey, SymmetricKey as _};
use rs_pass_model::{Item, ItemId, ItemKind, Login, SecretText, Timestamp, UrlMatch, VaultId};
use rs_pass_vault::{
    Error, LockedVault, Result, Scope, Vault, remove_all_locked_indexes, remove_locked_index,
};
use secrecy::SecretString;

struct Fixture {
    dir: tempfile::TempDir,
    path: PathBuf,
    key: SuggestKey,
    secret_key: rs_pass_crypto::SecretKey,
}

impl Fixture {
    fn new() -> Result<(Self, Vault)> {
        let dir = tempfile::tempdir().map_err(|e| Error::KeyStore(e.to_string()))?;
        let path = dir.path().join("vault.rspass");
        let (vault, kit) = Vault::create_for_tests(&path, &SecretString::from("pw"))?;
        let key = SuggestKey::generate()?;
        let secret_key = kit.secret_key;
        Ok((
            Self {
                dir,
                path,
                key,
                secret_key,
            },
            vault,
        ))
    }

    fn data(&self) -> &std::path::Path {
        self.dir.path()
    }

    fn open(&self) -> Result<LockedVault> {
        LockedVault::open(&self.path, self.data(), &self.key)
    }

    fn sql(&self, statement: &str) -> rusqlite::Result<usize> {
        rusqlite::Connection::open(&self.path)?.execute(statement, [])
    }
}

fn login(vault: VaultId, title: &str) -> Item {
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
        kind: ItemKind::Login(Login {
            urls: vec![UrlMatch {
                url: format!("https://{}.example", title.to_lowercase()),
                rule: rs_pass_model::UrlRule::Domain,
            }],
            username: Some("alice".into()),
            password: Some(SecretText::from("hunter2".to_owned())),
            ..Login::default()
        }),
    }
}

fn titles(vault: &LockedVault) -> Vec<String> {
    vault
        .list(Scope::Active)
        .into_iter()
        .map(|t| t.title)
        .collect()
}

#[test]
fn locked_reader_lists_and_searches_items() -> Result<()> {
    let (fx, mut vault) = Fixture::new()?;
    vault.put(login(vault.id(), "Mail"))?;
    vault.put(login(vault.id(), "Bank"))?;
    vault.store_locked_index(fx.data(), &fx.key)?;
    let id = vault.id();
    drop(vault);
    let locked = fx.open()?;
    assert_eq!(locked.id(), id);
    assert_eq!(titles(&locked), ["Bank", "Mail"]);
    let hits = locked.search("mail", Scope::Active);
    assert_eq!(hits.len(), 1);
    assert_eq!(hits[0].username.as_deref(), Some("alice"));
    Ok(())
}

#[test]
fn wrong_suggest_key_is_unlock_error() -> Result<()> {
    let (fx, vault) = Fixture::new()?;
    vault.store_locked_index(fx.data(), &fx.key)?;
    let other = SuggestKey::generate()?;
    let err = LockedVault::open(&fx.path, fx.data(), &other).err();
    assert!(matches!(err, Some(Error::Unlock)), "{err:?}");
    Ok(())
}

#[test]
fn missing_or_removed_index_is_io_error() -> Result<()> {
    let (fx, vault) = Fixture::new()?;
    assert!(matches!(fx.open().err(), Some(Error::Io { .. })));
    vault.store_locked_index(fx.data(), &fx.key)?;
    fx.open()?;
    remove_locked_index(fx.data(), vault.id())?;
    remove_locked_index(fx.data(), vault.id())?;
    assert!(matches!(fx.open().err(), Some(Error::Io { .. })));
    vault.store_locked_index(fx.data(), &fx.key)?;
    remove_all_locked_indexes(fx.data())?;
    remove_all_locked_indexes(fx.data())?;
    assert!(matches!(fx.open().err(), Some(Error::Io { .. })));
    Ok(())
}

#[test]
fn tampered_index_file_is_unlock_error() -> Result<()> {
    let (fx, vault) = Fixture::new()?;
    vault.store_locked_index(fx.data(), &fx.key)?;
    let file = fx
        .data()
        .join("locked")
        .join(format!("{}.index", vault.id()));
    let mut bytes = std::fs::read(&file).map_err(|e| Error::KeyStore(e.to_string()))?;
    if let Some(last) = bytes.last_mut() {
        *last ^= 1;
    }
    std::fs::write(&file, bytes).map_err(|e| Error::KeyStore(e.to_string()))?;
    assert!(matches!(fx.open().err(), Some(Error::Unlock)));
    Ok(())
}

#[test]
fn tampered_record_signature_is_rejected() -> Result<()> {
    let (fx, mut vault) = Fixture::new()?;
    vault.put(login(vault.id(), "Mail"))?;
    vault.store_locked_index(fx.data(), &fx.key)?;
    drop(vault);
    fx.sql("UPDATE records SET signature = zeroblob(64)")?;
    assert!(matches!(fx.open().err(), Some(Error::Integrity(_))));
    Ok(())
}

#[test]
fn uncertified_device_is_rejected_like_unlock() -> Result<()> {
    let (fx, mut vault) = Fixture::new()?;
    vault.put(login(vault.id(), "Mail"))?;
    vault.store_locked_index(fx.data(), &fx.key)?;
    drop(vault);
    fx.sql("UPDATE devices SET cert = x'00'")?;
    assert!(matches!(fx.open().err(), Some(Error::Integrity(_))));
    Ok(())
}

#[test]
fn trashed_and_purged_items_are_not_listed() -> Result<()> {
    let (fx, mut vault) = Fixture::new()?;
    let (keep, trash, purge) = (
        login(vault.id(), "Keep"),
        login(vault.id(), "Trash"),
        login(vault.id(), "Purge"),
    );
    let (trash_id, purge_id) = (trash.id, purge.id);
    for item in [keep, trash, purge] {
        vault.put(item)?;
    }
    vault.trash(trash_id)?;
    vault.trash(purge_id)?;
    vault.purge(purge_id)?;
    vault.store_locked_index(fx.data(), &fx.key)?;
    let locked = fx.open()?;
    assert_eq!(titles(&locked), ["Keep"]);
    let trashed: Vec<_> = locked
        .list(Scope::Trash)
        .into_iter()
        .map(|t| t.id)
        .collect();
    assert_eq!(trashed, [trash_id]);
    assert_eq!(locked.list(Scope::All).len(), 2);
    Ok(())
}

#[test]
fn edits_after_sealing_are_read_and_reseal_keeps_working() -> Result<()> {
    let (fx, mut vault) = Fixture::new()?;
    let mut item = login(vault.id(), "Mail");
    vault.put(item.clone())?;
    vault.store_locked_index(fx.data(), &fx.key)?;
    item.title = "Mailbox".into();
    vault.put(item)?;
    vault.put(login(vault.id(), "Bank"))?;
    assert_eq!(titles(&fx.open()?), ["Bank", "Mailbox"]);
    vault.store_locked_index(fx.data(), &fx.key)?;
    assert_eq!(titles(&fx.open()?), ["Bank", "Mailbox"]);
    Ok(())
}

#[cfg(unix)]
#[test]
fn locked_index_is_owner_only() -> Result<()> {
    use std::os::unix::fs::PermissionsExt as _;
    let (fx, vault) = Fixture::new()?;
    vault.store_locked_index(fx.data(), &fx.key)?;
    let dir = fx.data().join("locked");
    let mode = |p: &std::path::Path| std::fs::metadata(p).map(|m| m.permissions().mode() & 0o777);
    let file = dir.join(format!("{}.index", vault.id()));
    assert_eq!(mode(&dir).ok(), Some(0o700));
    assert_eq!(mode(&file).ok(), Some(0o600));
    Ok(())
}

#[test]
fn login_hidden_while_locked_shows_only_after_unlock() -> Result<()> {
    let (fx, mut vault) = Fixture::new()?;
    vault.put(login(vault.id(), "Mail"))?;
    let mut bank = login(vault.id(), "Bank");
    if let ItemKind::Login(l) = &mut bank.kind {
        l.hide_while_locked = true;
    }
    vault.put(bank)?;
    vault.store_locked_index(fx.data(), &fx.key)?;
    drop(vault);
    assert_eq!(titles(&fx.open()?), ["Mail"]);
    let vault = Vault::unlock(&fx.path, &SecretString::from("pw"), &fx.secret_key)?;
    let mut all: Vec<_> = vault
        .list(Scope::Active)?
        .into_iter()
        .map(|t| t.title)
        .collect();
    all.sort();
    assert_eq!(all, ["Bank", "Mail"]);
    Ok(())
}

#[test]
fn locked_tiers_of_the_unlocked_vault_match_the_locked_view() -> Result<()> {
    let (fx, mut vault) = Fixture::new()?;
    vault.put(login(vault.id(), "Mail"))?;
    let mut bank = login(vault.id(), "Bank");
    if let ItemKind::Login(l) = &mut bank.kind {
        l.hide_while_locked = true;
    }
    vault.put(bank)?;
    vault.store_locked_index(fx.data(), &fx.key)?;
    let unlocked: Vec<_> = vault
        .locked_tiers(Scope::Active)?
        .into_iter()
        .cloned()
        .collect();
    assert_eq!(unlocked, fx.open()?.list(Scope::Active));
    assert_eq!(unlocked.len(), 1);
    assert_eq!(unlocked[0].title, "Mail");
    Ok(())
}

#[test]
fn vault_kept_out_of_locked_suggestions_has_no_locked_index() -> Result<()> {
    let (fx, mut vault) = Fixture::new()?;
    vault.put(login(vault.id(), "Mail"))?;
    vault.store_locked_index(fx.data(), &fx.key)?;
    assert!(vault.suggest_while_locked()?);
    vault.set_suggest_while_locked(false)?;
    // An old wrap cannot bypass a permission change before the next cache refresh.
    assert_eq!(fx.open()?.list(Scope::All), []);
    assert_eq!(fx.open()?.search("Mail", Scope::Active), []);
    vault.store_locked_index(fx.data(), &fx.key)?;
    drop(vault);
    assert!(matches!(fx.open(), Err(Error::Io { .. })));
    Ok(())
}
