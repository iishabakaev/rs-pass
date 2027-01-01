//! Files written by v0.1.0 (`tests/fixtures/v0.1.0`): a vault file and its sync folder
//! (device log, join file with membership entries). Every later version must open them
//! (`docs/tech/formats.md`). The fixtures are written once, for the release, and never again.

use std::path::{Path, PathBuf};

use rs_pass_crypto::SecretKey;
use rs_pass_model::{
    Card, CustomField, CustomKind, Item, ItemId, ItemKind, Login, Note, SecretText, Timestamp,
    UrlMatch, UrlRule, VaultId,
};
use rs_pass_vault::{Error, Result, Role, Scope, Vault, rekey_account};
use secrecy::{ExposeSecret, SecretString};

const PASSWORD: &str = "fixture password v0.1.0";
const TITLES: [&str; 4] = ["Card", "Hidden", "Mail", "Note"];
/// One URL per match rule (login "Hidden").
const RULES: [(&str, UrlRule); 7] = [
    ("shop.test", UrlRule::Domain),
    ("https://shop.test", UrlRule::Host),
    ("https://shop.test/login", UrlRule::Exact),
    ("https://shop\\.test/.*", UrlRule::Regex),
    ("https://shop.test/account", UrlRule::StartsWith),
    ("old.shop.test", UrlRule::Never),
    ("androidapp://test.shop", UrlRule::Exact),
];

fn io(e: impl std::fmt::Display) -> Error {
    Error::KeyStore(e.to_string())
}

fn fixtures() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/v0.1.0")
}

fn item(vault: VaultId, title: &str, kind: ItemKind) -> Item {
    Item {
        id: ItemId::new_random(),
        vault_id: vault,
        title: title.into(),
        tags: vec!["fixture".into()],
        favorite: title == "Mail",
        notes: Some(SecretText::from("notes".to_owned())),
        custom: vec![CustomField {
            label: "pin".into(),
            kind: CustomKind::Hidden,
            value: SecretText::from("4321".to_owned()),
            section: None,
            id: None,
        }],
        created: Timestamp(1_760_000_000_000),
        modified: Timestamp(1_760_000_000_000),
        deleted_at: None,
        attachments: rs_pass_model::Attachments::default(),
        kind,
    }
}

fn login(password: &str) -> ItemKind {
    ItemKind::Login(Login {
        username: Some("alice@example.com".into()),
        password: Some(SecretText::from(password.to_owned())),
        totp: Some(SecretText::from("JBSWY3DPEHPK3PXP".to_owned())),
        ..Login::default()
    })
}

/// Copy `from` (a file or a directory tree) to `to`.
fn copy(from: &Path, to: &Path) -> Result<()> {
    if from.is_file() {
        std::fs::copy(from, to).map_err(io)?;
        return Ok(());
    }
    std::fs::create_dir_all(to).map_err(io)?;
    for entry in std::fs::read_dir(from).map_err(io)? {
        let entry = entry.map_err(io)?;
        copy(&entry.path(), &to.join(entry.file_name()))?;
    }
    Ok(())
}

fn credentials() -> Result<(SecretString, SecretKey)> {
    let text = std::fs::read_to_string(fixtures().join("TEST-ONLY-secret-key.txt")).map_err(io)?;
    Ok((SecretString::from(PASSWORD), SecretKey::parse(text.trim())?))
}

fn titles(vault: &Vault, scope: Scope) -> Result<Vec<String>> {
    let mut t: Vec<_> = vault.list(scope)?.into_iter().map(|i| i.title).collect();
    t.sort();
    Ok(t)
}

fn mail_id(vault: &Vault) -> Result<ItemId> {
    vault
        .list(Scope::Active)?
        .into_iter()
        .find(|item| item.title == "Mail")
        .map(|item| item.id)
        .ok_or(Error::Format)
}

fn check_password(item: &Item, expected: &str) {
    assert!(matches!(&item.kind, ItemKind::Login(login)
        if login.password.as_ref().is_some_and(|p| p.expose() == expected)));
}

/// Login edited once (history), a login hidden while locked, a trashed note, a card; shared
/// with a second account, so
/// the join file and log carry membership entries and a key rotation.
#[test]
#[ignore = "writes tests/fixtures/v0.1.0; run only when cutting v0.1.0"]
fn write_v0_1_0_fixtures() -> Result<()> {
    let out = fixtures();
    std::fs::create_dir_all(out.join("sync")).map_err(io)?;
    let path = out.join("vault.rspass");
    let (mut vault, kit) = Vault::create_for_tests(&path, &SecretString::from(PASSWORD))?;
    let mut mail = item(vault.id(), "Mail", login("first"));
    vault.put(mail.clone())?;
    mail.kind = login("second");
    vault.put(mail)?;
    let note = item(
        vault.id(),
        "Note",
        ItemKind::Note(Note {
            body: SecretText::from("body".to_owned()),
        }),
    );
    let note_id = note.id;
    vault.put(note)?;
    vault.trash(note_id)?;
    vault.put(item(
        vault.id(),
        "Card",
        ItemKind::Card(Card {
            number: Some(SecretText::from("4111111111111111".to_owned())),
            ..Card::default()
        }),
    ))?;
    let mut hidden = item(vault.id(), "Hidden", login("h"));
    if let ItemKind::Login(l) = &mut hidden.kind {
        l.hide_while_locked = true;
        l.urls = RULES
            .iter()
            .map(|(url, rule)| UrlMatch {
                url: (*url).to_owned(),
                rule: *rule,
            })
            .collect();
    }
    vault.put(hidden)?;
    let other = tempfile::tempdir().map_err(io)?;
    let (bob, _) =
        Vault::create_for_tests(&other.path().join("bob.rspass"), &SecretString::from("bob"))?;
    vault.share(bob.member_key(), Role::Editor)?;
    vault.sync_attach(&out.join("sync"))?;
    vault.sync_now()?;
    let key = kit.secret_key.to_text();
    std::fs::write(out.join("TEST-ONLY-secret-key.txt"), key.expose_secret()).map_err(io)?;
    Ok(())
}

#[test]
fn v0_1_0_vault_file_opens() -> Result<()> {
    let dir = tempfile::tempdir().map_err(io)?;
    let path = dir.path().join("vault.rspass");
    copy(&fixtures().join("vault.rspass"), &path)?;
    let (password, key) = credentials()?;
    let vault = Vault::unlock(&path, &password, &key)?;
    assert_eq!(titles(&vault, Scope::All)?, TITLES);
    assert_eq!(titles(&vault, Scope::Trash)?, ["Note"]);
    let mail = mail_id(&vault)?;
    check_password(&vault.get(mail)?, "second");
    assert_eq!(vault.history(mail)?.len(), 1);
    let hidden = vault
        .list(Scope::Active)?
        .into_iter()
        .find(|t| t.title == "Hidden")
        .ok_or(Error::Format)?;
    let rules: Vec<_> = hidden
        .urls
        .iter()
        .map(|u| (u.url.as_str(), u.rule))
        .collect();
    assert_eq!(rules, RULES);
    assert_eq!(vault.members()?.len(), 2);
    // Opened again after its migration ran.
    drop(vault);
    Vault::unlock(&path, &password, &key)?;
    Ok(())
}

#[test]
fn v0_1_0_history_can_be_restored_after_resealing_and_rekey() -> Result<()> {
    let dir = tempfile::tempdir().map_err(io)?;
    let path = dir.path().join("vault.rspass");
    copy(&fixtures().join("vault.rspass"), &path)?;
    let (password, key) = credentials()?;
    let mut vault = Vault::unlock(&path, &password, &key)?;
    let mail = mail_id(&vault)?;
    // Reseal the copy locally and disconnect its original folder before rekey preflight.
    vault.sync_detach()?;
    drop(vault);
    let changed = rekey_account(std::slice::from_ref(&path), &password, &key)?;
    assert!(changed.complete());
    assert!(matches!(
        Vault::unlock(&path, &password, &key),
        Err(Error::Unlock)
    ));
    let mut vault = Vault::unlock(&path, &password, &changed.kit.secret_key)?;
    check_password(&vault.get(mail)?, "second");
    let history = vault.history(mail)?;
    let [first] = history.as_slice() else {
        return Err(Error::Format);
    };
    check_password(&first.item, "first");
    vault.restore_revision_from(mail, first.hlc, Some(first.device))?;
    drop(vault);

    let reopened = Vault::unlock(&path, &password, &changed.kit.secret_key)?;
    check_password(&reopened.get(mail)?, "first");
    let history = reopened.history(mail)?;
    check_password(&history.first().ok_or(Error::Format)?.item, "second");
    assert_eq!(titles(&reopened, Scope::All)?, TITLES);
    assert_eq!(titles(&reopened, Scope::Trash)?, ["Note"]);
    assert_eq!(reopened.members()?.len(), 2);
    Ok(())
}

#[test]
fn v0_1_0_sync_folder_joins() -> Result<()> {
    let dir = tempfile::tempdir().map_err(io)?;
    let folder = dir.path().join("sync");
    copy(&fixtures().join("sync"), &folder)?;
    let (password, key) = credentials()?;
    let joined = Vault::join(&folder, &dir.path().join("joined.rspass"), &password, &key)?;
    assert_eq!(titles(&joined, Scope::All)?, TITLES);
    assert_eq!(joined.members()?.len(), 2);
    Ok(())
}

fn set_user_version(path: &Path, version: u32) -> Result<()> {
    let conn = rusqlite::Connection::open(path)?;
    conn.pragma_update(None, "user_version", version)?;
    Ok(())
}

#[test]
fn vault_file_from_a_newer_rs_pass_is_refused() -> Result<()> {
    let dir = tempfile::tempdir().map_err(io)?;
    let path = dir.path().join("vault.rspass");
    copy(&fixtures().join("vault.rspass"), &path)?;
    set_user_version(&path, 99)?;
    let (password, key) = credentials()?;
    assert!(matches!(
        Vault::unlock(&path, &password, &key),
        Err(Error::NewerFormat)
    ));
    Ok(())
}

#[test]
fn file_from_before_migrations_is_brought_up_to_date() -> Result<()> {
    let dir = tempfile::tempdir().map_err(io)?;
    let path = dir.path().join("vault.rspass");
    copy(&fixtures().join("vault.rspass"), &path)?;
    set_user_version(&path, 0)?;
    let (password, key) = credentials()?;
    assert_eq!(
        titles(&Vault::unlock(&path, &password, &key)?, Scope::All)?,
        TITLES
    );
    Ok(())
}

#[test]
fn other_sqlite_file_is_not_a_vault_and_stays_untouched() -> Result<()> {
    let dir = tempfile::tempdir().map_err(io)?;
    let path = dir.path().join("other.sqlite");
    rusqlite::Connection::open(&path)?.execute_batch("CREATE TABLE t (x)")?;
    let (password, key) = credentials()?;
    assert!(matches!(
        Vault::unlock(&path, &password, &key),
        Err(Error::Format)
    ));
    let tables: i64 = rusqlite::Connection::open(&path)?.query_row(
        "SELECT count(*) FROM sqlite_master WHERE type = 'table'",
        [],
        |r| r.get(0),
    )?;
    assert_eq!(tables, 1);
    Ok(())
}
