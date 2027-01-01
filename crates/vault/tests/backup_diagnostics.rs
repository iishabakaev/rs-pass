//! File-operation diagnostics preserve backup outcomes without exposing vault data.

use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use rs_pass_crypto::SecretKey;
use rs_pass_model::{Item, ItemId, ItemKind, Note, SecretText, Timestamp, VaultId};
use rs_pass_vault::{Error, Result, Scope, Vault, backup, before_restore, restore};
use secrecy::{ExposeSecret, SecretString};
use tracing::Dispatch;

const PRIVATE: &str = "private-backup-password-title-body-and-path";
const STORAGE_DETAIL: &str = "private-backup-storage-payload";
// Scoped subscribers rebuild tracing's process-wide callsite interest cache.
static CAPTURE_LOCK: Mutex<()> = Mutex::new(());

#[test]
fn backup_and_restore_preserve_snapshot_and_archive_without_logging_private_data() -> Result<()> {
    let _lock = CAPTURE_LOCK.lock().expect("capture lock");
    let (fixture, mut vault) = Fixture::new()?;
    let capture = Capture::default();
    tracing::dispatcher::with_default(&capture.dispatch(), || -> Result<()> {
        assert_eq!(backup(&fixture.path, &fixture.copy)?.id, vault.id());
        assert!(matches!(
            backup(&fixture.path, &fixture.copy),
            Err(Error::Exists(path)) if path == fixture.copy
        ));
        let later = note(vault.id());
        let later_id = later.id;
        vault.put(later)?;
        fixture.assert_items(&fixture.copy, &[fixture.first])?;
        fixture.assert_items(&fixture.path, &[fixture.first, later_id])?;
        drop(vault);

        assert_eq!(restore(&fixture.copy, &fixture.path)?.id, fixture.id);
        fixture.assert_items(&fixture.path, &[fixture.first])?;
        fixture.assert_items(&before_restore(&fixture.path), &[fixture.first, later_id])?;
        assert!(matches!(
            restore(&fixture.copy, &fixture.path),
            Err(Error::Exists(path)) if path == before_restore(&fixture.path)
        ));
        let foreign_path = fixture.dir.path().join("foreign.rspass");
        let (foreign, _) = Vault::create_for_tests(&foreign_path, &fixture.password)?;
        let foreign_id = foreign.id();
        drop(foreign);
        assert!(matches!(
            restore(&fixture.copy, &foreign_path),
            Err(Error::Format)
        ));
        assert_eq!(Vault::peek(&foreign_path)?.id, foreign_id);
        assert!(!before_restore(&foreign_path).exists());
        fixture.assert_items(&fixture.path, &[fixture.first])?;
        fixture.assert_items(&before_restore(&fixture.path), &[fixture.first, later_id])?;
        Ok(())
    })?;
    let text = capture.text();
    assert_events(
        &text,
        &[
            ("DEBUG", "started", "backup", None),
            ("DEBUG", "succeeded", "backup", None),
            ("DEBUG", "started", "backup", None),
            ("WARN", "failed", "backup", Some("exists")),
            ("DEBUG", "started", "restore", None),
            ("DEBUG", "succeeded", "restore", None),
            ("DEBUG", "started", "restore", None),
            ("WARN", "failed", "restore", Some("exists")),
            ("DEBUG", "started", "restore", None),
            ("WARN", "failed", "restore", Some("format")),
        ],
    );
    fixture.assert_private(&text);
    Ok(())
}

#[test]
fn failed_restore_marker_keeps_current_file_and_reports_storage_without_private_details()
-> Result<()> {
    let _lock = CAPTURE_LOCK.lock().expect("capture lock");
    let (fixture, mut vault) = Fixture::new()?;
    let folder = fixture.dir.path().join("sync");
    std::fs::create_dir(&folder).map_err(io)?;
    vault.sync_attach(&folder)?;
    vault.sync_now()?;
    backup(&fixture.path, &fixture.copy)?;
    let connection = rusqlite::Connection::open(&fixture.copy)?;
    connection.execute_batch(
        "CREATE TRIGGER refuse_restore_marker BEFORE INSERT ON meta
         WHEN NEW.key = 'sync.restored'
         BEGIN SELECT RAISE(ABORT, 'private-backup-storage-payload'); END;",
    )?;
    drop(connection);
    let later = note(vault.id());
    let later_id = later.id;
    vault.put(later)?;
    drop(vault);

    let capture = Capture::default();
    let result = tracing::dispatcher::with_default(&capture.dispatch(), || {
        restore(&fixture.copy, &fixture.path)
    });
    assert!(matches!(
        result,
        Err(Error::Storage(rusqlite::Error::SqliteFailure(_, Some(detail))))
            if detail == STORAGE_DETAIL
    ));
    fixture.assert_items(&fixture.path, &[fixture.first, later_id])?;
    assert!(!before_restore(&fixture.path).exists());
    let text = capture.text();
    assert_events(
        &text,
        &[
            ("DEBUG", "started", "restore", None),
            ("WARN", "failed", "restore", Some("storage")),
        ],
    );
    fixture.assert_private(&text);
    Ok(())
}

struct Fixture {
    dir: tempfile::TempDir,
    path: PathBuf,
    copy: PathBuf,
    password: SecretString,
    key: SecretKey,
    id: VaultId,
    first: ItemId,
}

impl Fixture {
    fn new() -> Result<(Self, Vault)> {
        let dir = tempfile::Builder::new()
            .prefix(PRIVATE)
            .tempdir()
            .map_err(io)?;
        let path = dir.path().join("vault.rspass");
        let copy = dir.path().join("backup.rspass");
        let password = SecretString::from(PRIVATE);
        let (mut vault, kit) = Vault::create_for_tests(&path, &password)?;
        let item = note(vault.id());
        let first = item.id;
        vault.put(item)?;
        let fixture = Self {
            dir,
            path,
            copy,
            password,
            key: kit.secret_key,
            id: vault.id(),
            first,
        };
        Ok((fixture, vault))
    }

    fn assert_items(&self, path: &Path, expected: &[ItemId]) -> Result<()> {
        let opened = Vault::unlock(path, &self.password, &self.key)?;
        assert_eq!(opened.list(Scope::All)?.len(), expected.len());
        for id in expected {
            let item = opened.get(*id)?;
            assert_eq!(item.title, PRIVATE);
            let ItemKind::Note(note) = item.kind else {
                return Err(Error::Format);
            };
            assert_eq!(note.body.expose(), PRIVATE);
        }
        Ok(())
    }

    fn assert_private(&self, text: &str) {
        for value in [
            PRIVATE,
            STORAGE_DETAIL,
            self.dir.path().to_str().expect("UTF-8 path"),
            self.path.to_str().expect("UTF-8 path"),
            self.copy.to_str().expect("UTF-8 path"),
        ] {
            assert!(
                !text.contains(value),
                "private vault data entered diagnostics"
            );
        }
        assert!(!text.contains(self.key.to_text().expose_secret()));
        assert!(!text.contains(&self.id.to_string()));
        assert!(!text.contains(&self.first.to_string()));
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
                .with_env_filter("off,rs_pass_vault::backup=trace")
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

fn assert_events(text: &str, events: &[(&str, &str, &str, Option<&str>)]) {
    let lines: Vec<_> = text.lines().collect();
    assert_eq!(lines.len(), events.len(), "{text}");
    for (line, (level, outcome, operation, cause)) in lines.iter().zip(events) {
        let (actual_level, fields) = line
            .split_once("rs_pass_vault::backup: ")
            .expect("backup target");
        assert_eq!(actual_level.trim(), *level);
        let suffix = cause.map_or_else(String::new, |cause| format!(" cause=\"{cause}\""));
        assert_eq!(
            fields,
            format!("vault file operation {outcome} operation=\"{operation}\"{suffix}")
        );
    }
}
