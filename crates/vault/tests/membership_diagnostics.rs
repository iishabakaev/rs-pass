//! Membership outcomes retain local semantics without disclosing the roster or keys.

use std::io::{self, Write};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use rs_pass_crypto::Kek;
use rs_pass_vault::{Error, Result, Role, Vault};
use secrecy::{ExposeSecret, SecretString};
use tracing::Dispatch;

#[path = "membership_diagnostics/lifecycle.rs"]
mod lifecycle;
#[path = "membership_diagnostics/server.rs"]
mod server;

const PRIVATE: &str = "private-membership-name-password-and-path";
const STORAGE_DETAIL: &str = "private-membership-storage-payload";
// Scoped subscribers rebuild tracing's process-wide callsite interest cache.
static CAPTURE_LOCK: Mutex<()> = Mutex::new(());

#[test]
fn membership_changes_keep_roster_keys_and_roles_out_of_exact_operation_events() -> Result<()> {
    let _lock = CAPTURE_LOCK.lock().expect("capture lock");
    let mut accounts = Accounts::new()?;
    let capture = Capture::default();
    let dispatch = capture.dispatch();
    let before_share = accounts.owner.key_epoch();
    tracing::dispatcher::with_default(&dispatch, || -> Result<()> {
        accounts
            .owner
            .share(accounts.member.member_key(), Role::Editor)?;
        let after_share = accounts.owner.key_epoch();
        assert!(after_share > before_share);
        accounts.owner.sync_now()?;
        let mut member = accounts.join()?;
        accounts
            .owner
            .set_member_role(member.member_key().user_id, Role::Viewer)?;
        assert_eq!(accounts.owner.key_epoch(), after_share);
        accounts.owner.sync_now()?;
        member.sync_now()?;
        assert!(
            member
                .members()?
                .iter()
                .any(|entry| entry.me && entry.role == Role::Viewer)
        );
        accounts.owner.remove_member(member.member_key().user_id)?;
        assert!(accounts.owner.key_epoch() > after_share);
        assert!(
            accounts
                .owner
                .members()?
                .iter()
                .any(|entry| !entry.me && entry.removed)
        );
        accounts.owner.sync_now()?;
        assert!(matches!(member.sync_now(), Err(Error::NotMember)));
        Ok(())
    })?;
    let text = capture.text();
    assert_events(
        &text,
        &[
            ("share", "started", None),
            ("share", "succeeded", None),
            ("join_shared", "started", None),
            ("join_shared", "succeeded", None),
            ("set_member_role", "started", None),
            ("set_member_role", "succeeded", None),
            ("remove_member", "started", None),
            ("remove_member", "succeeded", None),
        ],
    );
    accounts.assert_private(&text);
    Ok(())
}

#[test]
fn refused_mutations_and_leave_preserve_authorization_without_roster_details() -> Result<()> {
    let _lock = CAPTURE_LOCK.lock().expect("capture lock");
    let mut accounts = Accounts::new()?;
    accounts
        .owner
        .share(accounts.member.member_key(), Role::Editor)?;
    accounts.owner.sync_now()?;
    let mut member = accounts.join()?;
    let capture = Capture::default();
    let dispatch = capture.dispatch();
    tracing::dispatcher::with_default(&dispatch, || -> Result<()> {
        let owner_key = accounts.owner.member_key();
        assert!(matches!(
            member.share(owner_key.clone(), Role::Owner),
            Err(Error::NotOwner)
        ));
        assert!(matches!(
            member.set_member_role(owner_key.user_id, Role::Viewer),
            Err(Error::NotOwner)
        ));
        assert!(matches!(
            member.remove_member(owner_key.user_id),
            Err(Error::NotOwner)
        ));
        assert!(matches!(accounts.owner.leave(), Err(Error::NotMember)));
        assert!(matches!(
            accounts.owner.set_member_role([41; 16], Role::Viewer),
            Err(Error::NotMember)
        ));
        assert!(matches!(
            accounts.owner.remove_member([41; 16]),
            Err(Error::NotMember)
        ));
        let epoch = member.key_epoch();
        member.leave()?;
        assert_eq!(member.key_epoch(), epoch);
        assert!(
            member
                .members()?
                .iter()
                .any(|entry| entry.me && entry.removed)
        );
        assert!(matches!(member.leave(), Err(Error::NotMember)));
        assert!(matches!(
            member.share(owner_key, Role::Editor),
            Err(Error::NotMember)
        ));
        Ok(())
    })?;
    let text = capture.text();
    assert_events(
        &text,
        &[
            ("share", "started", None),
            ("share", "failed", Some("not_owner")),
            ("set_member_role", "started", None),
            ("set_member_role", "failed", Some("not_owner")),
            ("remove_member", "started", None),
            ("remove_member", "failed", Some("not_owner")),
            ("leave", "started", None),
            ("leave", "failed", Some("not_member")),
            ("set_member_role", "started", None),
            ("set_member_role", "failed", Some("not_member")),
            ("remove_member", "started", None),
            ("remove_member", "failed", Some("not_member")),
            ("leave", "started", None),
            ("leave", "succeeded", None),
            ("leave", "started", None),
            ("leave", "failed", Some("not_member")),
            ("share", "started", None),
            ("share", "failed", Some("not_member")),
        ],
    );
    accounts.assert_private(&text);
    Ok(())
}

#[test]
fn failed_rotation_preserves_membership_and_reports_the_original_storage_error() -> Result<()> {
    let _lock = CAPTURE_LOCK.lock().expect("capture lock");
    let mut accounts = Accounts::new()?;
    let member = accounts.member.member_key();
    accounts.owner.share(member.clone(), Role::Editor)?;
    let epoch = accounts.owner.key_epoch();
    let connection = rusqlite::Connection::open(&accounts.owner_path)?;
    connection.execute_batch(
        "CREATE TRIGGER refuse_key_rotation BEFORE UPDATE ON meta
         WHEN NEW.key = 'vault_key'
         BEGIN SELECT RAISE(ABORT, 'private-membership-storage-payload'); END;",
    )?;
    let capture = Capture::default();
    let result = tracing::dispatcher::with_default(&capture.dispatch(), || {
        accounts.owner.remove_member(member.user_id)
    });
    assert!(
        matches!(result, Err(Error::Storage(rusqlite::Error::SqliteFailure(_, Some(ref detail)))) if detail == STORAGE_DETAIL)
    );
    assert_eq!(accounts.owner.key_epoch(), epoch);
    assert!(accounts.owner.members()?.iter().any(|entry| {
        entry.key.user_id == member.user_id && !entry.removed && entry.role == Role::Editor
    }));
    let text = capture.text();
    assert_events(
        &text,
        &[
            ("remove_member", "started", None),
            ("remove_member", "failed", Some("storage")),
        ],
    );
    accounts.assert_private(&text);
    assert!(!text.contains(STORAGE_DETAIL));
    Ok(())
}

struct Accounts {
    dir: tempfile::TempDir,
    owner_path: PathBuf,
    owner: Vault,
    owner_kek: Kek,
    member: Vault,
    member_kek: Kek,
    folder: PathBuf,
    keys: Vec<SecretString>,
}

impl Accounts {
    fn new() -> Result<Self> {
        let dir = tempfile::Builder::new()
            .prefix(PRIVATE)
            .tempdir()
            .map_err(io)?;
        let owner_path = dir.path().join("owner.rspass");
        let password = SecretString::from(PRIVATE);
        let (mut owner, owner_kit) = Vault::create_for_tests(&owner_path, &password)?;
        owner.set_name(PRIVATE)?;
        let owner_kek = Vault::unlock_key(&owner_path, &password, &owner_kit.secret_key)?;
        let member_path = dir.path().join("member.rspass");
        let (member, member_kit) = Vault::create_for_tests(&member_path, &password)?;
        let member_kek = Vault::unlock_key(&member_path, &password, &member_kit.secret_key)?;
        let folder = dir.path().join("shared-folder");
        std::fs::create_dir(&folder).map_err(io)?;
        owner.sync_attach(&folder)?;
        Ok(Self {
            dir,
            owner_path,
            owner,
            owner_kek,
            member,
            member_kek,
            folder,
            keys: vec![
                owner_kit.secret_key.to_text(),
                member_kit.secret_key.to_text(),
            ],
        })
    }

    fn join(&self) -> Result<Vault> {
        self.member.join_shared(
            &self.member_kek,
            &self.folder,
            &self.dir.path().join("joined.rspass"),
        )
    }

    fn assert_private(&self, text: &str) {
        for value in [
            PRIVATE,
            "Owner",
            "Editor",
            "Viewer",
            "only owners can change members",
            "not a member of this vault",
        ] {
            assert!(!text.contains(value), "membership data entered diagnostics");
        }
        assert!(!text.contains(&self.dir.path().display().to_string()));
        for vault in [&self.owner, &self.member] {
            let key = vault.member_key();
            for value in [
                vault.id().to_string(),
                key.to_text(),
                key.safety_number(),
                format!("{:?}", key.user_id),
            ] {
                assert!(
                    !text.contains(&value),
                    "member identity entered diagnostics"
                );
            }
        }
        for key in &self.keys {
            assert!(
                !text.contains(key.expose_secret()),
                "Secret Key entered diagnostics"
            );
        }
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
                .with_env_filter("off,rs_pass_vault::members::operation_log=trace")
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
    for (line, (operation, outcome, cause)) in lines.iter().zip(events) {
        let (level, fields) = line
            .split_once("rs_pass_vault::members::operation_log: ")
            .expect("membership target");
        assert_eq!(level.trim(), if cause.is_some() { "WARN" } else { "DEBUG" });
        let suffix = cause.map_or_else(String::new, |cause| format!(" cause=\"{cause}\""));
        assert_eq!(
            fields,
            format!("membership operation {outcome} operation=\"{operation}\"{suffix}")
        );
    }
}
