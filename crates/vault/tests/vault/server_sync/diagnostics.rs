//! Service-account outcomes preserve access checks without exposing machine credentials.

use std::io::{self, Write};
use std::sync::{Arc, Mutex};

use rs_pass_vault::{Role, ServiceAccount};
use secrecy::ExposeSecret as _;
use tracing::Dispatch;

use super::{Error, Result, Setup, Vault, login, password};

const PRIVATE: &str = "private-service-name-title-password-and-path";
const STORAGE_DETAIL: &str = "private-service-storage-payload";
// Scoped subscribers rebuild tracing's process-wide callsite interest cache.
static CAPTURE_LOCK: Mutex<()> = Mutex::new(());

#[test]
fn service_lifecycle_events_preserve_reader_access_anchor_pins_and_removal() -> Result<()> {
    let _lock = CAPTURE_LOCK.lock().expect("capture lock");
    let (setup, mut owner, _) = Setup::two_devices()?;
    let item = login(owner.id(), PRIVATE, PRIVATE);
    let id = item.id;
    owner.put(item)?;
    let (mut other, _) =
        Vault::create_for_tests(&setup.path("private-other.rspass"), &setup.password)?;
    other.sync_attach_server(&setup.server.url, None)?;
    let capture = Capture::default();
    let mut tokens = Vec::new();
    tracing::dispatcher::with_default(&capture.dispatch(), || -> Result<()> {
        let token = owner.create_service_account(PRIVATE, Role::Viewer)?;
        let account = ServiceAccount::parse(&token)?;
        assert_eq!(
            owner.service_accounts()?,
            [(account.member_key()?.user_id, PRIVATE.into())]
        );
        owner.sync_now()?;
        let mut cache = account.open(owner.id(), &setup.path("private-cache"))?;
        assert_eq!(password(&cache.get(id)?), Some(PRIVATE));
        assert!(matches!(
            cache.put(login(owner.id(), PRIVATE, PRIVATE)),
            Err(Error::ReadOnly)
        ));

        let updated =
            other.add_service_account(ServiceAccount::parse(&token)?, PRIVATE, Role::Viewer)?;
        other.sync_now()?;
        assert!(matches!(
            account.open(other.id(), &setup.path("unpinned")),
            Err(Error::FolderMismatch)
        ));
        assert!(!setup.path("unpinned").exists());
        let updated_account = ServiceAccount::parse(&updated)?;
        let other_cache = updated_account.open(other.id(), &setup.path("other-cache"))?;
        assert_eq!(
            other_cache.service_accounts()?.len(),
            0,
            "aliases remain local"
        );
        assert!(matches!(
            cache.create_service_account(PRIVATE, Role::Owner),
            Err(Error::NotOwner)
        ));
        assert!(matches!(
            cache.add_service_account(ServiceAccount::parse(&updated)?, PRIVATE, Role::Owner),
            Err(Error::NotOwner)
        ));

        owner.remove_member(account.member_key()?.user_id)?;
        owner.sync_now()?;
        assert!(matches!(
            account.open(owner.id(), &setup.path("removed")),
            Err(Error::NotMember)
        ));
        assert!(!setup.path("removed").exists());
        tokens.extend([token, updated]);
        Ok(())
    })?;
    let text = capture.text();
    assert_events(
        &text,
        &[
            ("create", "started", None),
            ("create", "succeeded", None),
            ("open", "started", None),
            ("open", "succeeded", None),
            ("add", "started", None),
            ("add", "succeeded", None),
            ("open", "started", None),
            ("open", "failed", Some("folder_mismatch")),
            ("open", "started", None),
            ("open", "succeeded", None),
            ("create", "started", None),
            ("create", "failed", Some("not_owner")),
            ("add", "started", None),
            ("add", "failed", Some("not_owner")),
            ("open", "started", None),
            ("open", "failed", Some("not_member")),
        ],
    );
    assert_private(&text, &setup);
    for token in tokens {
        assert!(!text.contains(token.as_str()));
    }
    Ok(())
}

#[test]
fn service_failures_keep_partial_membership_and_original_errors_without_false_success() -> Result<()>
{
    let _lock = CAPTURE_LOCK.lock().expect("capture lock");
    let (setup, mut owner, _) = Setup::two_devices()?;
    let token = owner.create_service_account(PRIVATE, Role::Viewer)?;
    owner.sync_now()?;
    let account = ServiceAccount::parse(&token)?;
    let (mut other, _) =
        Vault::create_for_tests(&setup.path("private-other.rspass"), &setup.password)?;
    let capture = Capture::default();
    tracing::dispatcher::with_default(&capture.dispatch(), || -> Result<()> {
        assert!(matches!(
            other.create_service_account(PRIVATE, Role::Viewer),
            Err(Error::NotAttached)
        ));
        let state = setup.path(PRIVATE);
        std::fs::write(&state, PRIVATE).map_err(super::io)?;
        assert!(matches!(
            account.open(owner.id(), &state),
            Err(Error::Io {
                op: "create state directory",
                ..
            })
        ));
        assert_eq!(std::fs::read_to_string(state).map_err(super::io)?, PRIVATE);

        let connection = rusqlite::Connection::open(setup.path("a.rspass"))?;
        connection.execute_batch(
            "CREATE TRIGGER refuse_service_alias BEFORE INSERT ON meta
             WHEN NEW.key LIKE 'sa.%'
             BEGIN SELECT RAISE(ABORT, 'private-service-storage-payload'); END;",
        )?;
        let members = owner.members()?.len();
        let epoch = owner.key_epoch();
        assert_storage_error(owner.create_service_account(PRIVATE, Role::Viewer));
        assert!(owner.key_epoch() > epoch);
        assert_eq!(owner.members()?.len(), members + 1);
        assert_eq!(owner.service_accounts()?.len(), 1);

        other.sync_attach_server(&setup.server.url, None)?;
        let other_token = other.create_service_account(PRIVATE, Role::Viewer)?;
        let other_account = ServiceAccount::parse(&other_token)?;
        let user = other_account.member_key()?.user_id;
        assert_storage_error(owner.add_service_account(other_account, PRIVATE, Role::Viewer));
        assert!(
            owner
                .members()?
                .iter()
                .any(|m| m.key.user_id == user && !m.removed)
        );
        assert_eq!(owner.service_accounts()?.len(), 1);
        Ok(())
    })?;
    let text = capture.text();
    assert_events(
        &text,
        &[
            ("create", "started", None),
            ("create", "failed", Some("not_attached")),
            ("open", "started", None),
            ("open", "failed", Some("io")),
            ("create", "started", None),
            ("create", "failed", Some("storage")),
            ("create", "started", None),
            ("create", "succeeded", None),
            ("add", "started", None),
            ("add", "failed", Some("storage")),
        ],
    );
    assert_private(&text, &setup);
    assert!(!text.contains(token.as_str()));
    Ok(())
}

fn assert_storage_error<T>(result: Result<T>) {
    assert!(matches!(
        result,
        Err(Error::Storage(rusqlite::Error::SqliteFailure(_, Some(detail))))
            if detail == STORAGE_DETAIL
    ));
}

fn assert_private(text: &str, setup: &Setup) {
    let secret_key = setup.secret_key.to_text();
    for private in [
        PRIVATE,
        STORAGE_DETAIL,
        setup.password.expose_secret(),
        secret_key.expose_secret(),
        setup.server.url.as_str(),
        setup.dir.path().to_str().expect("UTF-8 path"),
    ] {
        assert!(
            !text.contains(private),
            "service-account data entered diagnostics"
        );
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
                .with_env_filter("off,rs_pass_vault::service::operation_log=trace")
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
            .split_once("rs_pass_vault::service::operation_log: ")
            .expect("service-account target");
        assert_eq!(
            prefix.trim(),
            if cause.is_some() { "WARN" } else { "DEBUG" }
        );
        let cause = cause.map_or_else(String::new, |c| format!(" cause=\"{c}\""));
        assert_eq!(
            fields,
            format!("service account operation {outcome} operation=\"{operation}\"{cause}")
        );
    }
}
