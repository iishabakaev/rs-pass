//! Vault behavior across store, crypto and index.

use std::path::{Path, PathBuf};

use rs_pass_crypto::{SecretKey, SymmetricKey as _};
use rs_pass_model::{
    Card, Hlc, Item, ItemId, ItemKind, Login, Note, SecretText, Timestamp, UrlMatch, UrlRule,
    VaultId,
};
use rs_pass_vault::{
    Error, FileSecretKeyStore, MemorySecretKeyStore, Result, Scope, SecretKeyStore, Settings, Vault,
};
use secrecy::{ExposeSecret, SecretString};

const DAY_MS: i64 = 24 * 60 * 60 * 1000;

struct Fixture {
    _dir: tempfile::TempDir,
    path: PathBuf,
    password: SecretString,
    secret_key: SecretKey,
}

impl Fixture {
    fn new() -> Result<(Self, Vault)> {
        let dir = tempfile::tempdir().map_err(|e| Error::KeyStore(e.to_string()))?;
        let path = dir.path().join("vault.rspass");
        let password = SecretString::from("correct horse");
        let (vault, kit) = Vault::create_for_tests(&path, &password)?;
        let fixture = Self {
            _dir: dir,
            path,
            password,
            secret_key: kit.secret_key,
        };
        Ok((fixture, vault))
    }

    fn unlock(&self) -> Result<Vault> {
        Vault::unlock(&self.path, &self.password, &self.secret_key)
    }

    fn sql(&self, statement: &str) -> rusqlite::Result<usize> {
        rusqlite::Connection::open(&self.path)?.execute(statement, [])
    }

    /// Newest record clock in the file, as `(hlc_wall, hlc_counter)`.
    fn max_hlc(&self) -> rusqlite::Result<(i64, i64)> {
        rusqlite::Connection::open(&self.path)?.query_row(
            "SELECT hlc_wall, hlc_counter FROM records
             ORDER BY hlc_wall DESC, hlc_counter DESC LIMIT 1",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
    }
}

fn login(vault: VaultId, title: &str, user: &str, password: &str) -> Item {
    Item {
        id: ItemId::new_random(),
        vault_id: vault,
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
            urls: vec![UrlMatch {
                url: format!("https://{}.example", title.to_lowercase()),
                rule: UrlRule::Domain,
            }],
            username: Some(user.into()),
            password: Some(SecretText::from(password.to_owned())),
            ..Login::default()
        }),
    }
}

fn password_of(item: &Item) -> Option<&str> {
    match &item.kind {
        ItemKind::Login(l) => l.password.as_ref().map(SecretText::expose),
        _ => None,
    }
}

fn titles(tiers: &[rs_pass_model::IndexTier]) -> Vec<&str> {
    tiers.iter().map(|t| t.title.as_str()).collect()
}

#[test]
fn create_then_unlock_round_trips() -> Result<()> {
    let (fx, vault) = Fixture::new()?;
    let id = vault.id();
    drop(vault);
    assert_eq!(fx.unlock()?.id(), id);
    assert_eq!(Vault::peek_id(&fx.path)?, id);
    Ok(())
}

#[test]
fn create_refuses_existing_file() -> Result<()> {
    let (fx, _vault) = Fixture::new()?;
    let again = Vault::create_for_tests(&fx.path, &fx.password);
    assert!(matches!(again, Err(Error::Exists(_))));
    Ok(())
}

#[test]
fn emergency_kit_carries_secret_key_that_unlocks() -> Result<()> {
    let dir = tempfile::tempdir().map_err(|e| Error::KeyStore(e.to_string()))?;
    let path = dir.path().join("v");
    let password = SecretString::from("pw");
    let (_, kit) = Vault::create_for_tests(&path, &password)?;
    let text = kit.to_text();
    let line = text
        .expose_secret()
        .lines()
        .find_map(|l| l.strip_prefix("Secret Key:"))
        .ok_or(Error::Format)?;
    let parsed = SecretKey::parse(line.trim())?;
    assert_eq!(Vault::unlock(&path, &password, &parsed)?.id(), kit.vault_id);
    Ok(())
}

#[test]
fn wrong_password_is_rejected() -> Result<()> {
    let (fx, _vault) = Fixture::new()?;
    let wrong = Vault::unlock(&fx.path, &SecretString::from("wrong"), &fx.secret_key);
    assert!(matches!(wrong, Err(Error::Unlock)));
    Ok(())
}

#[test]
fn wrong_secret_key_is_rejected() -> Result<()> {
    let (fx, _vault) = Fixture::new()?;
    let wrong = Vault::unlock(&fx.path, &fx.password, &SecretKey::generate()?);
    assert!(matches!(wrong, Err(Error::Unlock)));
    Ok(())
}

#[test]
fn checked_kek_unlocks_without_password() -> Result<()> {
    let (fx, vault) = Fixture::new()?;
    let id = vault.id();
    drop(vault);
    let kek = Vault::unlock_key(&fx.path, &fx.password, &fx.secret_key)?;
    assert_eq!(Vault::unlock_with_key(&fx.path, &kek)?.id(), id);
    let wrong = Vault::unlock_key(&fx.path, &SecretString::from("wrong"), &fx.secret_key);
    assert!(matches!(wrong, Err(Error::Unlock)));
    Ok(())
}

#[test]
fn foreign_kek_is_rejected() -> Result<()> {
    let (fx, _vault) = Fixture::new()?;
    let other = rs_pass_crypto::Kek::generate()?;
    assert!(matches!(
        Vault::unlock_with_key(&fx.path, &other),
        Err(Error::Unlock)
    ));
    Ok(())
}

#[test]
fn non_vault_file_is_format_error() -> Result<()> {
    let dir = tempfile::tempdir().map_err(|e| Error::KeyStore(e.to_string()))?;
    let path = dir.path().join("junk");
    std::fs::write(&path, b"not a database at all, just text")
        .map_err(|e| Error::KeyStore(e.to_string()))?;
    let res = Vault::unlock(&path, &SecretString::from("pw"), &SecretKey::generate()?);
    assert!(matches!(res, Err(Error::Format)));
    Ok(())
}

#[test]
fn put_get_list_search() -> Result<()> {
    let (_fx, mut vault) = Fixture::new()?;
    let mail = login(vault.id(), "Mail", "alice", "hunter2");
    let bank = login(vault.id(), "Bank", "bob", "s3cret");
    let (mail_id, bank_id) = (mail.id, bank.id);
    vault.put(mail)?;
    vault.put(bank)?;

    assert_eq!(password_of(&vault.get(mail_id)?), Some("hunter2"));
    assert_eq!(titles(&vault.list(Scope::Active)?), ["Bank", "Mail"]);
    assert_eq!(titles(&vault.search("alce", Scope::Active)?), ["Mail"]);
    assert_eq!(
        titles(&vault.search("bank.example", Scope::Active)?),
        ["Bank"]
    );
    assert_eq!(vault.search("work", Scope::Active)?.len(), 2);
    vault.put(login(vault.id(), "!Bang ^Caret", "c", "pw"))?;
    assert_eq!(
        titles(&vault.search("!bang", Scope::Active)?),
        ["!Bang ^Caret"]
    );
    assert_eq!(
        titles(&vault.search("^caret", Scope::Active)?),
        ["!Bang ^Caret"]
    );
    assert_eq!(vault.search("hunter2", Scope::Active)?.len(), 0);
    assert_eq!(vault.search("zzzz", Scope::Active)?.len(), 0);
    assert!(matches!(
        vault.get(ItemId::new_random()),
        Err(Error::NotFound(_))
    ));
    assert_eq!(vault.get(bank_id)?.title, "Bank");
    Ok(())
}

#[test]
fn search_finds_cards_by_brand_and_last_four_digits() -> Result<()> {
    let (_fx, mut vault) = Fixture::new()?;
    let mut card = login(vault.id(), "Travel", "", "");
    card.kind = ItemKind::Card(Card {
        brand: Some("Visa".into()),
        number: Some(SecretText::from("4111 1111 1111 4242".to_owned())),
        cvv: Some(SecretText::from("987".to_owned())),
        ..Card::default()
    });
    vault.put(card)?;
    vault.put(login(vault.id(), "Mail", "alice", "pw"))?;
    assert_eq!(
        titles(&vault.search("visa 4242", Scope::Active)?),
        ["Travel"]
    );
    assert_eq!(
        vault.search("1111", Scope::Active)?.len(),
        0,
        "only the last 4"
    );
    assert_eq!(vault.search("987", Scope::Active)?.len(), 0, "no CVV");
    Ok(())
}

#[test]
fn index_follows_renames_and_ranks_like_autofill() -> Result<()> {
    let (_fx, mut vault) = Fixture::new()?;
    let mut mail = login(vault.id(), "Mail", "alice", "pw");
    let id = mail.id;
    vault.put(mail.clone())?;
    vault.put(login(vault.id(), "Bank", "bob", "pw"))?;
    vault.put(login(vault.id(), "Café Ünïcode", "carl", "pw"))?;
    mail.title = "Archive".into();
    vault.put(mail)?;
    let list = vault.list(Scope::Active)?;
    let listed = titles(&list);
    assert_eq!(listed, ["Archive", "Bank", "Café Ünïcode"]);
    let borrowed: Vec<&str> = vault
        .tiers(Scope::Active)
        .map(|t| t.title.as_str())
        .collect();
    assert_eq!(borrowed, listed);
    assert_eq!(
        titles(&vault.search("mail.example", Scope::Active)?),
        ["Archive"]
    );
    assert_eq!(
        titles(&vault.search("archive", Scope::Active)?),
        ["Archive"]
    );
    assert_eq!(
        titles(&vault.search("cafe unic", Scope::Active)?),
        ["Café Ünïcode"]
    );
    assert!(vault.has_item(id));
    assert_eq!(vault.tier(id).map(|t| t.title.as_str()), Some("Archive"));
    vault.trash(id)?;
    assert!(vault.has_item(id), "trash included");
    let page = "https://login.bank.example/";
    let tiers = vault.list(Scope::Active)?;
    let expected: Vec<_> = rs_pass_autofill::rank(page, &tiers)
        .into_iter()
        .map(|(t, k)| (t.id, k))
        .collect();
    let ranked: Vec<_> = vault
        .rank(page)
        .into_iter()
        .map(|(t, k)| (t.id, k))
        .collect();
    assert_eq!(ranked.len(), 1);
    assert_eq!(ranked, expected);
    assert!(vault.rank("https://archive.example/").is_empty(), "trashed");
    Ok(())
}

#[test]
fn update_keeps_history_and_restore_revision_works() -> Result<()> {
    let (_fx, mut vault) = Fixture::new()?;
    let item = login(vault.id(), "Mail", "alice", "one");
    let id = item.id;
    vault.put(item)?;
    for pw in ["two", "three"] {
        let mut item = vault.get(id)?;
        if let ItemKind::Login(l) = &mut item.kind {
            l.password = Some(SecretText::from(pw.to_owned()));
        }
        vault.put(item)?;
    }
    vault.trash(id)?;

    let history = vault.history(id)?;
    let old: Vec<_> = history.iter().map(|r| password_of(&r.item)).collect();
    assert_eq!(old, [Some("two"), Some("one")]);

    let first: Hlc = history[1].hlc;
    vault.restore_revision(id, first)?;
    let current = vault.get(id)?;
    assert_eq!(password_of(&current), Some("one"));
    assert!(current.deleted_at.is_some(), "trash state kept");
    let old: Vec<_> = vault
        .history(id)?
        .iter()
        .map(|r| password_of(&r.item).map(str::to_owned))
        .collect();
    assert_eq!(old.first().cloned().flatten().as_deref(), Some("three"));
    assert!(matches!(
        vault.restore_revision(id, Hlc::new(1, 0)),
        Err(Error::RevisionNotFound { .. })
    ));
    Ok(())
}

#[test]
fn trash_restore_and_purge_expired() -> Result<()> {
    let (fx, mut vault) = Fixture::new()?;
    let keep = login(vault.id(), "Keep", "a", "1");
    let gone = login(vault.id(), "Gone", "b", "2");
    let (keep_id, gone_id) = (keep.id, gone.id);
    vault.put(keep)?;
    vault.put(gone)?;
    assert!(matches!(vault.restore(keep_id), Err(Error::NotTrashed(_))));
    assert!(matches!(vault.purge(keep_id), Err(Error::NotTrashed(_))));

    vault.trash(keep_id)?;
    vault.trash(gone_id)?;
    assert_eq!(titles(&vault.list(Scope::Trash)?), ["Gone", "Keep"]);
    assert_eq!(vault.list(Scope::Active)?.len(), 0);
    assert_eq!(vault.list(Scope::All)?.len(), 2);
    vault.restore(keep_id)?;
    assert_eq!(titles(&vault.list(Scope::Active)?), ["Keep"]);

    let trashed_at = vault.get(gone_id)?.deleted_at.ok_or(Error::Format)?;
    assert_eq!(
        vault.purge_expired(Timestamp(trashed_at.0 + 29 * DAY_MS))?,
        0
    );
    assert_eq!(
        vault.purge_expired(Timestamp(trashed_at.0 + 31 * DAY_MS))?,
        1
    );
    assert!(matches!(vault.get(gone_id), Err(Error::NotFound(_))));
    assert!(matches!(vault.history(gone_id), Err(Error::NotFound(_))));

    let rows: i64 = rusqlite::Connection::open(&fx.path)?.query_row(
        "SELECT count(*) FROM records WHERE item_id = ?1 AND deleted = 0",
        [gone_id.as_bytes().as_slice()],
        |r| r.get(0),
    )?;
    assert_eq!(rows, 0, "purge removes all revisions");
    let tombstone: (bool, i64) = rusqlite::Connection::open(&fx.path)?.query_row(
        "SELECT deleted, length(secret_ct) FROM records WHERE item_id = ?1",
        [gone_id.as_bytes().as_slice()],
        |r| Ok((r.get(0)?, r.get(1)?)),
    )?;
    assert_eq!(tombstone, (true, 0), "tombstone without ciphertexts");
    Ok(())
}

#[test]
fn records_are_signed() -> Result<()> {
    let (fx, mut vault) = Fixture::new()?;
    vault.put(login(vault.id(), "Mail", "alice", "pw"))?;
    let (rows, sig_len): (i64, i64) = rusqlite::Connection::open(&fx.path)?.query_row(
        "SELECT count(*), length(signature) FROM records",
        [],
        |r| Ok((r.get(0)?, r.get(1)?)),
    )?;
    assert_eq!((rows, sig_len), (1, 64));
    Ok(())
}

#[test]
fn tampered_ciphertext_is_detected() -> Result<()> {
    let (fx, mut vault) = Fixture::new()?;
    let item = login(vault.id(), "Mail", "alice", "pw");
    let id = item.id;
    vault.put(item)?;
    fx.sql(
        "UPDATE records SET secret_ct = \
         CAST(substr(secret_ct, 1, 80) || \
              CASE substr(secret_ct, 81, 1) WHEN x'00' THEN x'01' ELSE x'00' END || \
              substr(secret_ct, 82) AS BLOB)",
    )?;
    assert!(matches!(vault.get(id), Err(Error::Integrity(i)) if i == id));
    drop(vault);
    assert!(matches!(fx.unlock(), Err(Error::Integrity(i)) if i == id));
    fx.sql("UPDATE records SET secret_ct = 'text, not a blob'")?;
    assert!(matches!(fx.unlock(), Err(Error::Integrity(i)) if i == id));
    Ok(())
}

#[test]
fn tampered_record_metadata_is_detected() -> Result<()> {
    let (fx, mut vault) = Fixture::new()?;
    let item = login(vault.id(), "Mail", "alice", "pw");
    let id = item.id;
    vault.put(item)?;
    drop(vault);
    fx.sql("UPDATE records SET deleted = 1")?;
    assert!(matches!(fx.unlock(), Err(Error::Integrity(i)) if i == id));
    fx.sql("UPDATE records SET deleted = 0, hlc_counter = hlc_counter + 1")?;
    assert!(matches!(fx.unlock(), Err(Error::Integrity(i)) if i == id));
    Ok(())
}

#[test]
fn reopen_persists_items_trash_history_and_settings() -> Result<()> {
    let (fx, mut vault) = Fixture::new()?;
    let mail = login(vault.id(), "Mail", "alice", "one");
    let id = mail.id;
    vault.put(mail)?;
    let mut edited = vault.get(id)?;
    edited.title = "Mail 2".into();
    vault.put(edited)?;
    let mut note = login(vault.id(), "Note", "x", "y");
    note.kind = ItemKind::Note(Note {
        body: SecretText::from("body".to_owned()),
    });
    let note_id = note.id;
    vault.put(note)?;
    vault.trash(note_id)?;
    assert_eq!(vault.settings()?, Settings::default(), "default until set");
    let settings = Settings {
        auto_lock_minutes: 15,
        clipboard_clear_seconds: 45,
        background_lock_seconds: 300,
    };
    vault.set_settings(&settings)?;
    let last = fx.max_hlc()?;
    drop(vault);

    let mut vault = fx.unlock()?;
    assert_eq!(vault.get(id)?.title, "Mail 2");
    assert_eq!(vault.history(id)?.len(), 1);
    assert_eq!(titles(&vault.list(Scope::Trash)?), ["Note"]);
    assert_eq!(vault.settings()?, settings);
    vault.put(login(vault.id(), "New", "n", "n"))?;
    assert!(fx.max_hlc()? > last, "clock resumes after reopen");
    Ok(())
}

fn unlock_with_store(
    path: &Path,
    password: &SecretString,
    store: &dyn SecretKeyStore,
) -> Result<Vault> {
    let key = store.load(Vault::peek_id(path)?)?.ok_or(Error::Unlock)?;
    Vault::unlock(path, password, &key)
}

#[test]
fn stored_secret_key_unlocks_with_password_only() -> Result<()> {
    let (fx, vault) = Fixture::new()?;
    let dir = tempfile::tempdir().map_err(|e| Error::KeyStore(e.to_string()))?;
    let stores: [Box<dyn SecretKeyStore>; 2] = [
        Box::new(MemorySecretKeyStore::default()),
        Box::new(FileSecretKeyStore::new(dir.path().to_path_buf())),
    ];
    for store in &stores {
        store.save(vault.id(), &fx.secret_key)?;
        assert_eq!(
            unlock_with_store(&fx.path, &fx.password, store.as_ref())?.id(),
            vault.id()
        );
        store.forget(vault.id())?;
        assert!(store.load(vault.id())?.is_none());
    }
    Ok(())
}

#[test]
fn import_adds_fresh_items_keeping_source_timestamps_and_trash() -> Result<()> {
    let (fx, mut vault) = Fixture::new()?;
    let foreign = VaultId::from_bytes([9; 16]);
    let mut kept = login(foreign, "Mail", "alice", "pw1");
    kept.created = Timestamp(100);
    kept.modified = Timestamp(200);
    let mut binned = login(foreign, "Old", "bob", "pw2");
    binned.deleted_at = Some(Timestamp(300));
    let source_id = kept.id;
    let report = vault.import(vec![kept, binned])?;
    assert_eq!((report.added, report.trashed), (2, 1));
    drop(vault);
    let vault = fx.unlock()?;
    let active = vault.list(Scope::Active)?;
    assert_eq!(titles(&active), ["Mail"]);
    assert_eq!(titles(&vault.list(Scope::Trash)?), ["Old"]);
    let mail = vault.get(active[0].id)?;
    assert_ne!(mail.id, source_id);
    assert_eq!(mail.vault_id, vault.id());
    assert_eq!(
        (mail.created, mail.modified),
        (Timestamp(100), Timestamp(200))
    );
    assert_eq!(password_of(&mail), Some("pw1"));
    Ok(())
}

#[test]
fn export_yields_decrypted_items_outside_trash() -> Result<()> {
    let (_fx, mut vault) = Fixture::new()?;
    let id = vault.id();
    vault.put(login(id, "Bank", "carol", "pw3"))?;
    let gone = login(id, "Gone", "dave", "pw4");
    let gone_id = gone.id;
    vault.put(gone)?;
    vault.trash(gone_id)?;
    let items = vault.export().collect::<Result<Vec<_>>>()?;
    assert_eq!(items.len(), 1);
    assert_eq!(items[0].title, "Bank");
    assert_eq!(password_of(&items[0]), Some("pw3"));
    Ok(())
}
