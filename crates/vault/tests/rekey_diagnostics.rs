//! Rekey outcomes distinguish partial changes without disclosing account or key data.

use std::io::{self, Write};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use rs_pass_crypto::SecretKey;
use rs_pass_model::{Item, ItemId, ItemKind, Note, SecretText, Timestamp, VaultId};
use rs_pass_vault::{Error, Result, Vault, rekey_account};
use secrecy::{ExposeSecret, SecretString};
use tracing::Dispatch;

const PRIVATE: &str = "private-rekey-password-name-title-and-path";
const STORAGE_DETAIL: &str = "private-rekey-storage-payload";
// Scoped subscribers rebuild tracing's process-wide callsite interest cache.
static CAPTURE_LOCK: Mutex<()> = Mutex::new(());

#[test]
fn full_rekey_preserves_items_and_replaces_credentials_without_logging_either_key() -> Result<()> {
    let _lock = CAPTURE_LOCK.lock().expect("capture lock");
    let account = Account::new()?;
    let capture = Capture::default();
    let changed = tracing::dispatcher::with_default(&capture.dispatch(), || {
        rekey_account(&account.paths, &account.password, &account.old_key)
    })?;
    assert_eq!(changed.rekeyed, account.paths);
    assert!(changed.not_rekeyed.is_empty());
    for (path, id) in account.paths.iter().zip(&account.items) {
        assert!(matches!(
            Vault::unlock(path, &account.password, &account.old_key),
            Err(Error::Unlock)
        ));
        let opened = Vault::unlock(path, &account.password, &changed.kit.secret_key)?;
        assert_eq!(opened.get(*id)?.title, PRIVATE);
        let ItemKind::Note(note) = opened.get(*id)?.kind else {
            return Err(Error::Format);
        };
        assert_eq!(note.body.expose(), PRIVATE);
    }
    let text = capture.text();
    assert_events(
        &text,
        &[("DEBUG", "started", None), ("DEBUG", "succeeded", None)],
    );
    account.assert_private(&text);
    assert!(!text.contains(changed.kit.secret_key.to_text().expose_secret()));
    Ok(())
}

#[test]
fn refused_preflight_keeps_every_vault_on_original_credentials_without_false_success() -> Result<()>
{
    let _lock = CAPTURE_LOCK.lock().expect("capture lock");
    let account = Account::new()?;
    let salts = account.salts()?;
    let capture = Capture::default();
    tracing::dispatcher::with_default(&capture.dispatch(), || {
        assert!(matches!(
            rekey_account(&[], &account.password, &account.old_key),
            Err(Error::Format)
        ));
        assert!(matches!(
            rekey_account(
                &account.paths,
                &SecretString::from("wrong-private-password"),
                &account.old_key
            ),
            Err(Error::Unlock)
        ));
    });
    assert_eq!(account.salts()?, salts);
    account.assert_old_items()?;
    let text = capture.text();
    assert_events(
        &text,
        &[
            ("DEBUG", "started", None),
            ("WARN", "failed", Some("format")),
            ("DEBUG", "started", None),
            ("WARN", "failed", Some("unlock")),
        ],
    );
    account.assert_private(&text);
    assert!(!text.contains("wrong-private-password"));
    Ok(())
}

#[test]
fn skipped_vault_keeps_original_error_and_key_while_partial_result_retains_new_kit() -> Result<()> {
    let _lock = CAPTURE_LOCK.lock().expect("capture lock");
    let account = Account::new()?;
    let skipped_path = &account.paths[1];
    let connection = rusqlite::Connection::open(skipped_path)?;
    connection.execute_batch(
        "CREATE TRIGGER refuse_membership BEFORE INSERT ON membership
         BEGIN SELECT RAISE(ABORT, 'private-rekey-storage-payload'); END;",
    )?;
    let capture = Capture::default();
    let changed = tracing::dispatcher::with_default(&capture.dispatch(), || -> Result<_> {
        let refused = rekey_account(
            std::slice::from_ref(skipped_path),
            &account.password,
            &account.old_key,
        );
        assert_storage_error(refused.as_ref().err().ok_or(Error::Format)?);
        account.assert_old_items()?;
        rekey_account(&account.paths, &account.password, &account.old_key)
    })?;
    assert_eq!(changed.rekeyed, [account.paths[0].clone()]);
    assert_eq!(changed.not_rekeyed.len(), 1);
    let skipped = &changed.not_rekeyed[0];
    assert_eq!(&skipped.path, skipped_path);
    assert_eq!(skipped.name.as_deref(), Some(PRIVATE));
    assert_storage_error(&skipped.error);
    let opened = Vault::unlock(
        &account.paths[0],
        &account.password,
        &changed.kit.secret_key,
    )?;
    assert_eq!(opened.get(account.items[0])?.title, PRIVATE);
    assert!(matches!(
        Vault::unlock(&account.paths[0], &account.password, &account.old_key),
        Err(Error::Unlock)
    ));
    let skipped = Vault::unlock(skipped_path, &account.password, &account.old_key)?;
    assert_eq!(skipped.get(account.items[1])?.title, PRIVATE);
    assert!(matches!(
        Vault::unlock(skipped_path, &account.password, &changed.kit.secret_key),
        Err(Error::Unlock)
    ));
    let text = capture.text();
    assert_events(
        &text,
        &[
            ("DEBUG", "started", None),
            ("WARN", "failed", Some("storage")),
            ("DEBUG", "started", None),
            ("WARN", "vault skipped", Some("storage")),
            ("WARN", "partially completed", None),
        ],
    );
    account.assert_private(&text);
    assert!(!text.contains(changed.kit.secret_key.to_text().expose_secret()));
    Ok(())
}

#[test]
fn late_switch_failure_preserves_prior_changes_and_original_error_without_success() -> Result<()> {
    let _lock = CAPTURE_LOCK.lock().expect("capture lock");
    let account = Account::new()?;
    let salts = account.salts()?;
    let connection = rusqlite::Connection::open(&account.paths[1])?;
    connection.execute_batch(
        "CREATE TRIGGER refuse_header_switch BEFORE UPDATE ON meta
         WHEN NEW.key = 'kdf_salt'
         BEGIN SELECT RAISE(ABORT, 'private-rekey-storage-payload'); END;",
    )?;
    let capture = Capture::default();
    let result = tracing::dispatcher::with_default(&capture.dispatch(), || {
        rekey_account(&account.paths, &account.password, &account.old_key)
    });
    let changed = result?;
    assert!(!changed.complete());
    assert_eq!(changed.rekeyed, [account.paths[0].clone()]);
    assert_eq!(changed.not_rekeyed.len(), 1);
    let unchanged = &changed.not_rekeyed[0];
    assert_eq!(unchanged.stage, rs_pass_vault::RekeyStage::Staged);
    assert_storage_error(&unchanged.error);
    let switched = Vault::unlock(
        &account.paths[0],
        &account.password,
        &changed.kit.secret_key,
    )?;
    assert_eq!(switched.get(account.items[0])?.title, PRIVATE);
    assert!(matches!(
        Vault::unlock(
            &account.paths[1],
            &account.password,
            &changed.kit.secret_key
        ),
        Err(Error::Unlock)
    ));
    let after = account.salts()?;
    assert_ne!(
        after[0], salts[0],
        "the first local switch already committed"
    );
    assert_eq!(
        after[1], salts[1],
        "the failed header transaction rolled back"
    );
    assert!(matches!(
        Vault::unlock(&account.paths[0], &account.password, &account.old_key),
        Err(Error::Unlock)
    ));
    let unchanged = Vault::unlock(&account.paths[1], &account.password, &account.old_key)?;
    assert_eq!(unchanged.get(account.items[1])?.title, PRIVATE);
    let text = capture.text();
    assert_events(
        &text,
        &[
            ("DEBUG", "started", None),
            ("WARN", "vault skipped", Some("storage")),
            ("WARN", "partially completed", None),
        ],
    );
    account.assert_private(&text);
    assert!(!text.contains(changed.kit.secret_key.to_text().expose_secret()));
    assert!(!text.contains(&switched.member_key().to_text()));
    Ok(())
}

#[test]
fn rotation_error_is_reported_after_the_new_header_commits() -> Result<()> {
    let _lock = CAPTURE_LOCK.lock().expect("capture lock");
    let account = Account::new()?;
    let conn = rusqlite::Connection::open(&account.paths[0])?;
    conn.execute_batch(
        "CREATE TRIGGER refuse_epoch BEFORE UPDATE ON meta
         WHEN NEW.key = 'key_epoch' AND NEW.value > OLD.value
         BEGIN SELECT RAISE(ABORT, 'private-rekey-storage-payload'); END;",
    )?;
    let capture = Capture::default();
    let changed = tracing::dispatcher::with_default(&capture.dispatch(), || {
        rekey_account(&account.paths, &account.password, &account.old_key)
    })?;
    assert!(!changed.complete());
    assert!(changed.not_rekeyed.is_empty());
    assert_eq!(changed.rekeyed, account.paths);
    assert_storage_error(
        changed.switched[0]
            .rotation_error
            .as_ref()
            .ok_or(Error::Format)?,
    );
    assert!(changed.switched[1].rotation_error.is_none());
    for (path, id) in account.paths.iter().zip(&account.items) {
        assert!(matches!(
            Vault::unlock(path, &account.password, &account.old_key),
            Err(Error::Unlock)
        ));
        assert_eq!(
            Vault::unlock(path, &account.password, &changed.kit.secret_key)?
                .get(*id)?
                .title,
            PRIVATE
        );
    }
    let text = capture.text();
    assert_events(
        &text,
        &[
            ("DEBUG", "started", None),
            ("WARN", "rotation failed", Some("storage")),
            ("WARN", "partially completed", None),
        ],
    );
    account.assert_private(&text);
    assert!(!text.contains(changed.kit.secret_key.to_text().expose_secret()));
    conn.execute_batch("DROP TRIGGER refuse_epoch")?;
    let saved = SecretKey::parse(changed.kit.secret_key.to_text().expose_secret())?;
    let retry = Vault::rekey_guarded(
        &account.paths,
        &account.password,
        &changed.kit.secret_key,
        Some(saved),
        |_| Ok(()),
        Vault::sync_now,
        |_| panic!("unexpected kit"),
    )?;
    assert!(retry.complete());
    let epoch: i64 = conn.query_row(
        "SELECT value FROM meta WHERE key = 'key_epoch'",
        [],
        |row| row.get(0),
    )?;
    assert!(epoch > 0);
    Ok(())
}

struct Account {
    dir: tempfile::TempDir,
    paths: Vec<PathBuf>,
    items: Vec<ItemId>,
    password: SecretString,
    old_key: SecretKey,
    identities: Vec<String>,
}

impl Account {
    fn new() -> Result<Self> {
        let dir = tempfile::Builder::new()
            .prefix(PRIVATE)
            .tempdir()
            .map_err(io)?;
        let password = SecretString::from(PRIVATE);
        let first_path = dir.path().join("first.rspass");
        let (mut first, kit) = Vault::create_for_tests(&first_path, &password)?;
        first.set_name(PRIVATE)?;
        let mut second = first.create_vault(first.kek(), dir.path(), PRIVATE)?;
        let second_path = rs_pass_vault::vault_path_in(dir.path(), second.id());
        let mut items = Vec::new();
        let mut identities = Vec::new();
        for vault in [&mut first, &mut second] {
            let item = note(vault.id());
            items.push(item.id);
            vault.put(item)?;
            let member = vault.member_key();
            identities.extend([
                vault.id().to_string(),
                member.to_text(),
                member.safety_number(),
                format!("{:?}", member.user_id),
            ]);
        }
        Ok(Self {
            dir,
            paths: vec![first_path, second_path],
            items,
            password,
            old_key: kit.secret_key,
            identities,
        })
    }

    fn salts(&self) -> Result<Vec<Vec<u8>>> {
        self.paths
            .iter()
            .map(|path| {
                Ok(rusqlite::Connection::open(path)?.query_row(
                    "SELECT value FROM meta WHERE key = 'kdf_salt'",
                    [],
                    |row| row.get(0),
                )?)
            })
            .collect()
    }

    fn assert_old_items(&self) -> Result<()> {
        for (path, id) in self.paths.iter().zip(&self.items) {
            assert_eq!(
                Vault::unlock(path, &self.password, &self.old_key)?
                    .get(*id)?
                    .title,
                PRIVATE
            );
        }
        Ok(())
    }

    fn assert_private(&self, text: &str) {
        for value in [
            PRIVATE,
            STORAGE_DETAIL,
            self.dir.path().to_str().expect("UTF-8 path"),
        ] {
            assert!(
                !text.contains(value),
                "private account data entered diagnostics"
            );
        }
        assert!(!text.contains(self.old_key.to_text().expose_secret()));
        for identity in &self.identities {
            assert!(
                !text.contains(identity),
                "account identity entered diagnostics"
            );
        }
        for id in &self.items {
            assert!(
                !text.contains(&id.to_string()),
                "item identity entered diagnostics"
            );
        }
    }
}

fn note(vault_id: VaultId) -> Item {
    Item {
        id: ItemId::new_random(),
        vault_id,
        title: PRIVATE.into(),
        tags: Vec::new(),
        favorite: false,
        notes: None,
        custom: Vec::new(),
        created: Timestamp(1),
        modified: Timestamp(1),
        deleted_at: None,
        attachments: rs_pass_model::Attachments::default(),
        kind: ItemKind::Note(Note {
            body: SecretText::from(PRIVATE.to_owned()),
        }),
    }
}

fn assert_storage_error(error: &Error) {
    assert!(
        matches!(error, Error::Storage(rusqlite::Error::SqliteFailure(_, Some(detail))) if detail == STORAGE_DETAIL)
    );
}

fn io(error: impl std::fmt::Display) -> Error {
    Error::KeyStore(error.to_string())
}

#[derive(Clone, Default)]
struct Capture(Arc<Mutex<Vec<u8>>>);

impl Write for Capture {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.0.lock().expect("log buffer").write_all(bytes)?;
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl Capture {
    fn dispatch(&self) -> Dispatch {
        let writer = self.clone();
        Dispatch::new(
            tracing_subscriber::fmt()
                .with_env_filter("off,rs_pass_vault::rekey::operation_log=trace")
                .with_ansi(false)
                .without_time()
                .with_writer(move || writer.clone())
                .finish(),
        )
    }

    fn text(&self) -> String {
        String::from_utf8(self.0.lock().expect("log buffer").clone()).expect("UTF-8 log")
    }
}

fn assert_events(text: &str, events: &[(&str, &str, Option<&str>)]) {
    let lines: Vec<_> = text.lines().collect();
    assert_eq!(lines.len(), events.len(), "{text}");
    for (line, (level, outcome, cause)) in lines.iter().zip(events) {
        let (actual_level, fields) = line
            .split_once("rs_pass_vault::rekey::operation_log: ")
            .expect("rekey target");
        assert_eq!(actual_level.trim(), *level);
        let suffix = cause.map_or_else(String::new, |cause| format!(" cause=\"{cause}\""));
        assert_eq!(
            fields,
            format!("account rekey {outcome} operation=\"rekey_account\"{suffix}")
        );
    }
}
