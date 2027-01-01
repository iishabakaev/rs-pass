//! History diagnostics preserve local revisions and keep their contents out of logs.

use std::io::{self, Write};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use rs_pass_crypto::SecretKey;
use rs_pass_model::{Hlc, Item, ItemId, ItemKind, Note, SecretText, Timestamp};
use rs_pass_vault::{Error, Result, Role, Vault};
use secrecy::{ExposeSecret as _, SecretString};
use tracing::Dispatch;

const PRIVATE: &str = "private-history-title-tag-note-and-path";
const CURRENT: &str = "private-history-current-secret";
const STORAGE_DETAIL: &str = "private-history-storage-payload";
// Scoped subscribers rebuild tracing's process-wide callsite interest cache.
static CAPTURE_LOCK: Mutex<()> = Mutex::new(());

#[test]
fn history_events_preserve_filtered_versions_restoration_and_original_refusals() -> Result<()> {
    let _lock = CAPTURE_LOCK.lock().expect("capture lock");
    let (fixture, mut vault) = Fixture::new()?;
    let mut item = item(&vault);
    let id = item.id;
    let created = item.created;
    vault.put(item.clone())?;
    let missing = ItemId::new_random();
    let absent_revision = Hlc::new(111_222_333_444, 17);
    let capture = Capture::default();
    tracing::dispatcher::with_default(&capture.dispatch(), || -> Result<()> {
        assert!(vault.history(id)?.is_empty());
        item.kind = ItemKind::Note(Note {
            body: SecretText::from(CURRENT.to_owned()),
        });
        vault.put(item)?;
        vault.trash(id)?;
        let deleted_at = vault.get(id)?.deleted_at;
        let history = vault.history(id)?;
        assert_eq!(history.len(), 1, "trash-only revisions stay hidden");
        assert_body(&history[0].item, PRIVATE);
        vault.restore_revision(id, history[0].hlc)?;
        let restored = vault.get(id)?;
        assert_body(&restored, PRIVATE);
        assert_eq!(restored.created, created);
        assert_eq!(restored.deleted_at, deleted_at);
        let history = vault.history(id)?;
        assert_body(&history[0].item, CURRENT);
        assert!(matches!(
            vault.restore_revision(id, absent_revision),
            Err(Error::RevisionNotFound { item, revision })
                if item == id && revision == absent_revision
        ));
        assert!(matches!(vault.history(missing), Err(Error::NotFound(i)) if i == missing));
        assert!(matches!(
            vault.restore_revision(missing, absent_revision),
            Err(Error::NotFound(i)) if i == missing
        ));
        Ok(())
    })?;
    let text = capture.text();
    assert_events(
        &text,
        &[
            ("history", "succeeded", None),
            ("history", "succeeded", None),
            ("restore_revision", "succeeded", None),
            ("history", "succeeded", None),
            ("restore_revision", "failed", Some("revision_not_found")),
            ("history", "failed", Some("not_found")),
            ("restore_revision", "failed", Some("not_found")),
        ],
    );
    fixture.assert_private(&text);
    for private in [
        id.to_string(),
        missing.to_string(),
        format!("{absent_revision:?}"),
    ] {
        assert!(!text.contains(&private));
    }
    Ok(())
}

#[test]
fn failed_history_writes_and_tampered_revisions_log_only_fixed_causes() -> Result<()> {
    let _lock = CAPTURE_LOCK.lock().expect("capture lock");
    let (fixture, mut vault) = Fixture::new()?;
    let id = put_history(&mut vault)?;
    let revision = vault.history(id)?[0].hlc;
    let connection = rusqlite::Connection::open(fixture.path())?;
    connection.execute_batch(
        "CREATE TRIGGER refuse_restore BEFORE INSERT ON records
         BEGIN SELECT RAISE(ABORT, 'private-history-storage-payload'); END;",
    )?;
    let capture = Capture::default();
    tracing::dispatcher::with_default(&capture.dispatch(), || -> Result<()> {
        assert!(matches!(
            vault.restore_revision(id, revision),
            Err(Error::Storage(rusqlite::Error::SqliteFailure(_, Some(detail))))
                if detail == STORAGE_DETAIL
        ));
        assert_body(&vault.get(id)?, CURRENT);
        let records: i64 =
            connection.query_row("SELECT count(*) FROM records", [], |r| r.get(0))?;
        assert_eq!(records, 2, "failed restore wrote no revision");
        connection.execute_batch(
            "DROP TRIGGER refuse_restore;
             UPDATE records SET secret_ct = zeroblob(length(secret_ct))
             WHERE seq = (SELECT min(seq) FROM records);",
        )?;
        assert!(matches!(vault.history(id), Err(Error::Integrity(i)) if i == id));
        assert!(matches!(
            vault.restore_revision(id, revision),
            Err(Error::Integrity(i)) if i == id
        ));
        assert_body(&vault.get(id)?, CURRENT);
        Ok(())
    })?;
    let text = capture.text();
    assert_events(
        &text,
        &[
            ("restore_revision", "failed", Some("storage")),
            ("history", "failed", Some("integrity")),
            ("restore_revision", "failed", Some("integrity")),
        ],
    );
    fixture.assert_private(&text);
    assert!(!text.contains(&id.to_string()));
    Ok(())
}

#[test]
fn viewers_can_read_history_but_restoration_keeps_its_read_only_refusal() -> Result<()> {
    let _lock = CAPTURE_LOCK.lock().expect("capture lock");
    let (fixture, mut owner) = Fixture::new()?;
    let id = put_history(&mut owner)?;
    let (member, _) = Vault::create_for_tests(
        &fixture.dir.path().join("private-history-viewer.rspass"),
        &fixture.password,
    )?;
    let folder = fixture.dir.path().join("private-history-shared");
    owner.sync_attach(&folder)?;
    owner.share(member.member_key(), Role::Viewer)?;
    owner.sync_now()?;
    let mut viewer = member.join_shared(
        member.kek(),
        &folder,
        &fixture
            .dir
            .path()
            .join("private-history-viewer-cache.rspass"),
    )?;
    let capture = Capture::default();
    tracing::dispatcher::with_default(&capture.dispatch(), || -> Result<()> {
        let history = viewer.history(id)?;
        assert_eq!(history.len(), 1);
        assert_body(&history[0].item, PRIVATE);
        assert!(matches!(
            viewer.restore_revision(id, history[0].hlc),
            Err(Error::ReadOnly)
        ));
        assert_body(&viewer.get(id)?, CURRENT);
        Ok(())
    })?;
    let text = capture.text();
    assert_events(
        &text,
        &[
            ("history", "succeeded", None),
            ("restore_revision", "failed", Some("read_only")),
        ],
    );
    fixture.assert_private(&text);
    assert!(!text.contains(&id.to_string()));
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
            assert!(!text.contains(private), "history data entered diagnostics");
        }
    }
}

fn put_history(vault: &mut Vault) -> Result<ItemId> {
    let mut item = item(vault);
    let id = item.id;
    vault.put(item.clone())?;
    item.kind = ItemKind::Note(Note {
        body: SecretText::from(CURRENT.to_owned()),
    });
    vault.put(item)?;
    Ok(id)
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
        created: Timestamp(1_773_408_000_123),
        modified: Timestamp(1),
        deleted_at: None,
        attachments: rs_pass_model::Attachments::default(),
        kind: ItemKind::Note(Note {
            body: SecretText::from(PRIVATE.to_owned()),
        }),
    }
}

fn assert_body(item: &Item, body: &str) {
    assert!(matches!(&item.kind, ItemKind::Note(note) if note.body.expose() == body));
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
                .with_env_filter("off,rs_pass_vault::history::operation_log=trace")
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
    assert_eq!(lines.len(), expected.len() * 2, "{text}");
    for (pair, (operation, outcome, cause)) in lines.as_chunks::<2>().0.iter().zip(expected) {
        for (line, outcome, cause) in [(pair[0], "started", None), (pair[1], *outcome, *cause)] {
            let (prefix, fields) = line
                .split_once("rs_pass_vault::history::operation_log: ")
                .expect("history target");
            assert_eq!(
                prefix.trim(),
                if cause.is_some() { "WARN" } else { "DEBUG" }
            );
            let cause = cause.map_or_else(String::new, |c| format!(" cause=\"{c}\""));
            assert_eq!(
                fields,
                format!("item history operation {outcome} operation=\"{operation}\"{cause}")
            );
        }
    }
}

#[test]
fn qualified_restore_requires_the_listed_device_and_preserves_legacy_ids() -> Result<()> {
    let _lock = CAPTURE_LOCK.lock().expect("capture lock");
    let (_fixture, mut vault) = Fixture::new()?;
    let id = put_history(&mut vault)?;
    let versions = vault.history_with_ids(id)?;
    let (token, revision) = &versions[0];
    let hlc = revision.hlc;
    assert_eq!(token, &format!("{}.{}", hlc.wall_ms(), hlc.counter()));
    assert!(matches!(
        vault.restore_revision_from(id, hlc, Some(rs_pass_model::DeviceId::new_random())),
        Err(Error::RevisionNotFound { .. })
    ));
    assert_body(&vault.get(id)?, CURRENT);
    vault.restore_revision_from(id, hlc, Some(revision.device))?;
    assert_body(&vault.get(id)?, PRIVATE);
    Ok(())
}
