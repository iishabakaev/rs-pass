use std::io::{self, Write};
use std::sync::{Arc, Mutex};

use rs_pass_model::{
    CustomField, CustomKind, ItemId, ItemKind, Login, SecretText, UrlMatch, UrlRule,
};
use secrecy::ExposeSecret as _;
use tracing::Dispatch;

use super::{URI, setup};
use crate::{CustomHotpField, Error, Result, Scope, Vault};

const TITLE: &str = "private-hotp-diagnostic-title";
const LABEL: &str = "private-hotp-diagnostic-label";
const URL: &str = "https://private-hotp.example/login";
const PACKAGE: &str = "dev.private.hotp";
const OTHER_URL: &str = "https://other-private-hotp.example/login";
const OTHER_PACKAGE: &str = "dev.other.private.hotp";
const SECRET: &str = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
const EXHAUSTED: &str = "18446744073709551615";
// Scoped subscribers rebuild tracing's process-wide callsite interest cache.
static CAPTURE_LOCK: Mutex<()> = Mutex::new(());

#[test]
fn consumption_selections_report_exact_outcomes_without_private_data() -> Result<()> {
    let _lock = CAPTURE_LOCK.lock().expect("capture lock");
    let (dir, mut vault, standalone) = setup()?;
    let (login, exhausted) = add_private_items(&mut vault, standalone)?;
    let capture = Capture::default();
    tracing::dispatcher::with_default(&capture.dispatch(), || -> Result<()> {
        assert_eq!(
            vault.consume_hotp(standalone)?.value.expose_secret(),
            "755224"
        );
        assert_eq!(
            vault.consume_login_hotp(login)?.value.expose_secret(),
            "755224"
        );
        assert_eq!(
            vault
                .consume_login_hotp_for_url(login, URL)?
                .value
                .expose_secret(),
            "287082"
        );
        assert_eq!(
            vault
                .consume_login_hotp_for_app(login, PACKAGE)?
                .value
                .expose_secret(),
            "359152"
        );
        assert_eq!(
            vault
                .consume_custom_hotp(login, CustomHotpField::Label(LABEL))?
                .value
                .expose_secret(),
            "755224"
        );
        assert!(matches!(
            vault.consume_login_hotp(standalone),
            Err(Error::NoHotp)
        ));
        assert!(matches!(
            vault.consume_login_hotp_for_url(login, OTHER_URL),
            Err(Error::UrlMismatch)
        ));
        assert!(matches!(
            vault.consume_login_hotp_for_app(login, OTHER_PACKAGE),
            Err(Error::UrlMismatch)
        ));
        assert!(matches!(
            vault.consume_hotp(exhausted),
            Err(Error::Otp(rs_pass_otp::Error::CounterExhausted))
        ));
        Ok(())
    })?;
    let text = capture.text();
    assert_events(
        &text,
        &[
            ("started", "builtin", None),
            ("succeeded", "builtin", None),
            ("started", "login", None),
            ("succeeded", "login", None),
            ("started", "url", None),
            ("succeeded", "url", None),
            ("started", "app", None),
            ("succeeded", "app", None),
            ("started", "custom", None),
            ("succeeded", "custom", None),
            ("started", "login", None),
            ("failed", "login", Some("no_hotp")),
            ("started", "url", None),
            ("failed", "url", Some("url_mismatch")),
            ("started", "app", None),
            ("failed", "app", Some("url_mismatch")),
            ("started", "builtin", None),
            ("failed", "builtin", Some("otp")),
        ],
    );
    assert_private(&text, &dir, &vault, &[standalone, login, exhausted]);
    Ok(())
}

#[test]
fn failed_commit_reports_storage_without_success_or_counter_consumption() -> Result<()> {
    let _lock = CAPTURE_LOCK.lock().expect("capture lock");
    let (dir, mut vault, id) = setup()?;
    let clock = vault.clock;
    let history = vault.history(id)?.len();
    let index = vault.index.list(Scope::All);
    drop(vault.index.take_changed());
    vault.store.conn().execute_batch(
        "PRAGMA foreign_keys = ON;
         CREATE TABLE private_hotp_parent (id INTEGER PRIMARY KEY);
         CREATE TABLE private_hotp_child (parent INTEGER REFERENCES private_hotp_parent(id)
             DEFERRABLE INITIALLY DEFERRED);
         CREATE TRIGGER private_hotp_commit AFTER INSERT ON records BEGIN
             INSERT INTO private_hotp_child VALUES (1);
         END;",
    )?;
    let capture = Capture::default();
    tracing::dispatcher::with_default(&capture.dispatch(), || -> Result<()> {
        assert!(matches!(vault.consume_hotp(id), Err(Error::Storage(_))));
        assert_eq!(vault.clock, clock);
        assert_eq!(vault.history(id)?.len(), history);
        assert_eq!(vault.index.list(Scope::All), index);
        assert!(vault.index.take_changed().is_empty());
        assert!(vault.store.conn().is_autocommit());
        let ItemKind::Totp(stored) = vault.get(id)?.kind else {
            panic!("OTP fixture");
        };
        assert_eq!(stored.uri.expose(), URI);
        vault
            .store
            .conn()
            .execute_batch("DROP TRIGGER private_hotp_commit")?;
        let code = vault.consume_hotp(id)?;
        assert_eq!(code.counter, 0);
        assert_eq!(code.value.expose_secret(), "755224");
        assert_eq!(vault.history(id)?.len(), history + 1);
        assert!(vault.index.take_changed().contains(&id));
        Ok(())
    })?;
    let text = capture.text();
    assert_events(
        &text,
        &[
            ("started", "builtin", None),
            ("failed", "builtin", Some("storage")),
            ("started", "builtin", None),
            ("succeeded", "builtin", None),
        ],
    );
    assert_private(&text, &dir, &vault, &[id]);
    Ok(())
}

fn add_private_items(vault: &mut Vault, standalone: ItemId) -> Result<(ItemId, ItemId)> {
    let mut item = vault.get(standalone)?;
    item.id = ItemId::new_random();
    item.title = TITLE.into();
    item.kind = ItemKind::Login(Login {
        username: Some("private-hotp-diagnostic-username".into()),
        urls: vec![
            UrlMatch {
                url: URL.into(),
                rule: UrlRule::Exact,
            },
            UrlMatch {
                url: format!("androidapp://{PACKAGE}"),
                rule: UrlRule::Exact,
            },
        ],
        totp: Some(SecretText::from(URI.to_owned())),
        ..Login::default()
    });
    item.custom.push(CustomField {
        id: None,
        label: LABEL.into(),
        kind: CustomKind::Totp,
        value: SecretText::from(URI.to_owned()),
        section: Some("private-hotp-diagnostic-section".into()),
    });
    let login = item.id;
    vault.put(item)?;
    let mut item = vault.get(standalone)?;
    item.id = ItemId::new_random();
    let ItemKind::Totp(otp) = &mut item.kind else {
        panic!("OTP fixture");
    };
    otp.uri = SecretText::from(URI.replace("counter=0", &format!("counter={EXHAUSTED}")));
    let exhausted = item.id;
    vault.put(item)?;
    Ok((login, exhausted))
}

fn assert_private(text: &str, dir: &tempfile::TempDir, vault: &Vault, ids: &[ItemId]) {
    for value in [
        URI,
        SECRET,
        EXHAUSTED,
        TITLE,
        LABEL,
        URL,
        PACKAGE,
        OTHER_URL,
        OTHER_PACKAGE,
        "755224",
        "287082",
        "359152",
        "correct horse",
        "ACME",
        "private-hotp-diagnostic-username",
        "private-hotp-diagnostic-section",
        "private_hotp_parent",
        "private_hotp_child",
        "private_hotp_commit",
    ] {
        assert!(
            !text.contains(value),
            "private HOTP data entered diagnostics"
        );
    }
    assert!(!text.contains(&vault.id().to_string()));
    assert!(!text.contains(dir.path().to_str().expect("UTF-8 path")));
    for id in ids {
        assert!(!text.contains(&id.to_string()));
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
                .with_env_filter("off,rs_pass_vault::hotp=trace")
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
    for (line, (outcome, selection, cause)) in lines.iter().zip(events) {
        let (level, fields) = line
            .split_once("rs_pass_vault::hotp: ")
            .expect("HOTP target");
        assert_eq!(
            level.trim(),
            if *outcome == "failed" {
                "WARN"
            } else {
                "DEBUG"
            }
        );
        let suffix = cause.map_or_else(String::new, |cause| format!(" cause=\"{cause}\""));
        assert_eq!(
            fields,
            format!("HOTP consumption {outcome} selection=\"{selection}\"{suffix}")
        );
    }
}
