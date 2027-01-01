//! Trash outcomes preserve revisions and atomic purges without disclosing item data.

use std::io::{self, Write};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use rs_pass_crypto::SecretKey;
use rs_pass_model::{Item, ItemId, ItemKind, Note, SecretText, Timestamp};
use rs_pass_vault::{Error, Result, Role, Vault};
use secrecy::{ExposeSecret as _, SecretString};
use tracing::Dispatch;

const PRIVATE: &str = "private-trash-title-tag-note-and-path";
const CURRENT: &str = "private-trash-current-secret";
const STORAGE_DETAIL: &str = "private-trash-storage-payload";
const RETENTION_MS: i64 = 30 * 24 * 60 * 60 * 1000;
// Scoped subscribers rebuild tracing's process-wide callsite interest cache.
static CAPTURE_LOCK: Mutex<()> = Mutex::new(());

#[test]
fn trash_events_preserve_history_noops_and_original_refusals_without_item_data() -> Result<()> {
    let _lock = CAPTURE_LOCK.lock().expect("capture lock");
    let (fixture, mut vault) = Fixture::new()?;
    let mut item = item(&vault);
    let id = item.id;
    vault.put(item.clone())?;
    item.kind = ItemKind::Note(Note {
        body: SecretText::from(CURRENT.to_owned()),
    });
    vault.put(item)?;
    let missing = ItemId::new_random();
    let capture = Capture::default();
    tracing::dispatcher::with_default(&capture.dispatch(), || -> Result<()> {
        assert!(matches!(vault.trash(missing), Err(Error::NotFound(i)) if i == missing));
        assert!(matches!(vault.restore(id), Err(Error::NotTrashed(i)) if i == id));
        assert!(matches!(vault.purge(id), Err(Error::NotTrashed(i)) if i == id));
        vault.trash(id)?;
        let records = fixture.records()?;
        let deleted_at = vault.get(id)?.deleted_at;
        vault.trash(id)?;
        assert_eq!(vault.get(id)?.deleted_at, deleted_at);
        assert_eq!(fixture.records()?, records, "no revision for a no-op");
        vault.restore(id)?;
        assert!(vault.get(id)?.deleted_at.is_none());
        let history = vault.history(id)?;
        assert_eq!(history.len(), 1);
        assert!(
            matches!(&history[0].item.kind, ItemKind::Note(note) if note.body.expose() == PRIVATE)
        );
        vault.trash(id)?;
        vault.purge(id)?;
        assert!(matches!(vault.get(id), Err(Error::NotFound(_))));
        assert!(matches!(vault.history(id), Err(Error::NotFound(_))));
        assert_eq!(fixture.records()?, 1, "only the sync tombstone remains");
        assert!(matches!(vault.purge(id), Err(Error::NotFound(i)) if i == id));
        Ok(())
    })?;
    let text = capture.text();
    assert_events(
        &text,
        &[
            ("trash", "started", None),
            ("trash", "failed", Some("not_found")),
            ("restore", "started", None),
            ("restore", "failed", Some("not_trashed")),
            ("purge", "started", None),
            ("purge", "failed", Some("not_trashed")),
            ("trash", "started", None),
            ("trash", "succeeded", None),
            ("trash", "started", None),
            ("trash", "succeeded", None),
            ("restore", "started", None),
            ("restore", "succeeded", None),
            ("trash", "started", None),
            ("trash", "succeeded", None),
            ("purge", "started", None),
            ("purge", "succeeded", None),
            ("purge", "started", None),
            ("purge", "failed", Some("not_found")),
        ],
    );
    fixture.assert_private(&text);
    assert!(!text.contains(&id.to_string()));
    assert!(!text.contains(&missing.to_string()));
    Ok(())
}

#[test]
fn selection_failure_logs_nested_success_but_preserves_atomic_rollback_and_storage_error()
-> Result<()> {
    let _lock = CAPTURE_LOCK.lock().expect("capture lock");
    let (fixture, mut vault) = Fixture::new()?;
    let [a, b, keep] = [item(&vault), item(&vault), item(&vault)];
    let ids = [a.id, b.id, keep.id];
    for item in [a, b, keep] {
        vault.put(item)?;
    }
    for &id in &ids[..2] {
        vault.trash(id)?;
    }
    let before = fixture.records()?;
    let connection = rusqlite::Connection::open(fixture.path())?;
    connection.execute_batch(
        "CREATE TRIGGER refuse_second_purge BEFORE INSERT ON records
         WHEN NEW.deleted = 1 AND (SELECT count(*) FROM records WHERE deleted = 1) > 0
         BEGIN SELECT RAISE(ABORT, 'private-trash-storage-payload'); END;",
    )?;
    let capture = Capture::default();
    tracing::dispatcher::with_default(&capture.dispatch(), || -> Result<()> {
        assert_eq!(vault.purge_many(&[ids[2]])?, 0, "active items are skipped");
        assert!(matches!(
            vault.purge_many(&[ids[0], ItemId::new_random()]),
            Err(Error::NotFound(_))
        ));
        assert!(matches!(
            vault.purge_many(&ids),
            Err(Error::Storage(rusqlite::Error::SqliteFailure(_, Some(detail))))
                if detail == STORAGE_DETAIL
        ));
        assert_eq!(fixture.records()?, before, "the first purge rolled back");
        for &id in &ids[..2] {
            assert!(vault.get(id)?.deleted_at.is_some(), "index was reloaded");
        }
        connection.execute_batch("DROP TRIGGER refuse_second_purge")?;
        assert_eq!(vault.purge_many(&ids)?, 2);
        assert!(vault.get(ids[2])?.deleted_at.is_none());
        assert!(matches!(vault.get(ids[0]), Err(Error::NotFound(_))));
        assert!(matches!(vault.get(ids[1]), Err(Error::NotFound(_))));
        assert_eq!(fixture.records()?, 3, "two tombstones and one active item");
        Ok(())
    })?;
    let text = capture.text();
    assert_events(
        &text,
        &[
            ("purge_many", "started", None),
            ("purge_many", "succeeded", None),
            ("purge_many", "started", None),
            ("purge_many", "failed", Some("not_found")),
            ("purge_many", "started", None),
            ("purge", "started", None),
            ("purge", "succeeded", None),
            ("purge", "started", None),
            ("purge", "failed", Some("storage")),
            ("purge_many", "failed", Some("storage")),
            ("purge_many", "started", None),
            ("purge", "started", None),
            ("purge", "succeeded", None),
            ("purge", "started", None),
            ("purge", "succeeded", None),
            ("purge_many", "succeeded", None),
        ],
    );
    fixture.assert_private(&text);
    for id in ids {
        assert!(!text.contains(&id.to_string()));
    }
    Ok(())
}

#[test]
fn retention_keeps_boundary_and_viewer_refusals_without_logging_cleanup_skips() -> Result<()> {
    let _lock = CAPTURE_LOCK.lock().expect("capture lock");
    let (fixture, mut owner) = Fixture::new()?;
    let (member, _) = Vault::create_for_tests(
        &fixture.dir.path().join("private-viewer.rspass"),
        &fixture.password,
    )?;
    let item = item(&owner);
    let id = item.id;
    owner.put(item)?;
    owner.trash(id)?;
    let deleted_at = owner.get(id)?.deleted_at.expect("trashed");
    let folder = fixture.dir.path().join("private-shared");
    owner.sync_attach(&folder)?;
    owner.share(member.member_key(), Role::Viewer)?;
    owner.sync_now()?;
    let mut viewer = member.join_shared(
        member.kek(),
        &folder,
        &fixture.dir.path().join("private-viewer-cache.rspass"),
    )?;
    let boundary = Timestamp(deleted_at.0 + RETENTION_MS);
    let capture = Capture::default();
    tracing::dispatcher::with_default(&capture.dispatch(), || -> Result<()> {
        assert!(matches!(viewer.purge(id), Err(Error::ReadOnly)));
        assert!(matches!(viewer.restore(id), Err(Error::ReadOnly)));
        assert!(matches!(viewer.purge_many(&[id]), Err(Error::ReadOnly)));
        assert_eq!(viewer.purge_expired(Timestamp(i64::MAX))?, 0);
        assert!(viewer.get(id)?.deleted_at.is_some());
        assert_eq!(owner.purge_expired(boundary)?, 0);
        assert!(owner.get(id)?.deleted_at.is_some());
        assert_eq!(owner.purge_expired(Timestamp(boundary.0 + 1))?, 1);
        assert!(matches!(owner.get(id), Err(Error::NotFound(_))));
        Ok(())
    })?;
    let text = capture.text();
    assert_events(
        &text,
        &[
            ("purge", "started", None),
            ("purge", "failed", Some("read_only")),
            ("restore", "started", None),
            ("restore", "failed", Some("read_only")),
            ("purge_many", "started", None),
            ("purge_many", "failed", Some("read_only")),
            ("purge_many", "started", None),
            ("purge_many", "succeeded", None),
            ("purge_many", "started", None),
            ("purge", "started", None),
            ("purge", "succeeded", None),
            ("purge_many", "succeeded", None),
        ],
    );
    fixture.assert_private(&text);
    Ok(())
}

struct Fixture {
    dir: tempfile::TempDir,
    password: SecretString,
    secret_key: SecretKey,
}

impl Fixture {
    fn new() -> Result<(Self, Vault)> {
        let dir = tempfile::tempdir().map_err(|e| Error::KeyStore(e.to_string()))?;
        let password = SecretString::from(PRIVATE);
        let (vault, kit) = Vault::create_for_tests(&dir.path().join(PRIVATE), &password)?;
        Ok((
            Self {
                dir,
                password,
                secret_key: kit.secret_key,
            },
            vault,
        ))
    }

    fn path(&self) -> PathBuf {
        self.dir.path().join(PRIVATE)
    }

    fn records(&self) -> Result<i64> {
        Ok(rusqlite::Connection::open(self.path())?.query_row(
            "SELECT count(*) FROM records",
            [],
            |row| row.get(0),
        )?)
    }

    fn assert_private(&self, text: &str) {
        let secret_key = self.secret_key.to_text();
        for private in [
            PRIVATE,
            CURRENT,
            STORAGE_DETAIL,
            self.password.expose_secret(),
            secret_key.expose_secret(),
            self.dir.path().to_str().expect("UTF-8 path"),
        ] {
            assert!(!text.contains(private), "item data entered diagnostics");
        }
    }
}

fn item(vault: &Vault) -> Item {
    Item {
        id: ItemId::new_random(),
        vault_id: vault.id(),
        title: PRIVATE.into(),
        tags: vec![PRIVATE.into()],
        favorite: false,
        notes: Some(SecretText::from(PRIVATE.to_owned())),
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
                .with_env_filter("off,rs_pass_vault::trash::operation_log=trace")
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

fn assert_events(text: &str, expected: &[(&str, &str, Option<&str>)]) {
    let lines: Vec<_> = text.lines().collect();
    assert_eq!(lines.len(), expected.len(), "{text}");
    for (line, (operation, outcome, cause)) in lines.iter().zip(expected) {
        let (prefix, fields) = line
            .split_once("rs_pass_vault::trash::operation_log: ")
            .expect("trash target");
        assert_eq!(
            prefix.trim(),
            if cause.is_some() { "WARN" } else { "DEBUG" }
        );
        let cause = cause.map_or_else(String::new, |c| format!(" cause=\"{c}\""));
        assert_eq!(
            fields,
            format!("trash operation {outcome} operation=\"{operation}\"{cause}")
        );
    }
}
