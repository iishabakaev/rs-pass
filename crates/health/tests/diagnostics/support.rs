//! Private health fixtures and scoped diagnostic capture.

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::io::{self, Write};
use std::sync::{Arc, Mutex};

use rs_pass_health::{Error, RangeSource, Result};
use rs_pass_model::{
    CustomField, CustomKind, Dismissal, Finding, Item, ItemId, ItemKind, Login, SecretText,
    Timestamp, UrlMatch, UrlRule, VaultId,
};
use sha1::{Digest, Sha1};
use tracing::Dispatch;

pub const PRIVATE: &str = "private-health-item-notes-custom-user.example";
pub const NOW: Timestamp = Timestamp(1_000 * 86_400_000);
// Scoped subscribers rebuild tracing's process-wide callsite interest cache.
pub static CAPTURE_LOCK: Mutex<()> = Mutex::new(());

pub fn login(password: &str) -> Item {
    Item {
        id: ItemId::new_random(),
        vault_id: VaultId::new_random(),
        title: PRIVATE.into(),
        tags: vec![PRIVATE.into()],
        favorite: false,
        notes: Some(SecretText::from(PRIVATE.to_owned())),
        custom: vec![CustomField {
            label: PRIVATE.into(),
            kind: CustomKind::Hidden,
            value: SecretText::from(PRIVATE.to_owned()),
            section: Some(PRIVATE.into()),
            id: None,
        }],
        created: Timestamp(0),
        modified: NOW,
        kind: ItemKind::Login(Login {
            urls: vec![UrlMatch {
                url: format!("http://{PRIVATE}/login"),
                rule: UrlRule::Domain,
            }],
            username: Some(PRIVATE.into()),
            password: Some(SecretText::from(password.to_owned())),
            ..Login::default()
        }),
        deleted_at: None,
        attachments: rs_pass_model::Attachments::default(),
    }
}

pub fn dismiss(item: &mut Item, finding: Finding) {
    let ItemKind::Login(login) = &mut item.kind else {
        panic!("login fixture");
    };
    login.dismissed.push(Dismissal { finding, at: NOW });
}

pub fn hash(password: &str) -> String {
    let mut output = String::new();
    for byte in Sha1::digest(password.as_bytes()) {
        write!(&mut output, "{byte:02X}").expect("hash formatting");
    }
    output
}

pub fn assert_private(text: &str, items: &[Item], passwords: &[&str]) {
    let mut private = vec![PRIVATE.to_owned()];
    for item in items {
        private.extend([item.id.to_string(), item.vault_id.to_string()]);
    }
    for password in passwords {
        let hash = hash(password);
        let (prefix, suffix) = hash.split_at(5);
        private.extend([
            (*password).to_owned(),
            hash.clone(),
            prefix.to_owned(),
            suffix.to_owned(),
            hash.to_ascii_lowercase(),
        ]);
    }
    for value in private {
        assert_ne!(value, "");
        assert!(
            !text.contains(&value),
            "diagnostic leaked protected fixture"
        );
    }
}

#[derive(Debug, Default)]
pub struct Source {
    pub responses: BTreeMap<String, Result<String>>,
    pub asked: RefCell<Vec<String>>,
}

impl RangeSource for Source {
    fn range(&self, prefix: &str) -> Result<String> {
        self.asked.borrow_mut().push(prefix.to_owned());
        match self
            .responses
            .get(prefix)
            .expect("unexpected range request")
        {
            Ok(body) => Ok(body.clone()),
            Err(Error::Unavailable(reason)) => Err(Error::Unavailable(reason.clone())),
            Err(Error::Response) => Err(Error::Response),
            Err(Error::Rng) => Err(Error::Rng),
            Err(error) => panic!("unexpected source error: {error}"),
        }
    }
}

#[derive(Clone, Default)]
pub struct Capture(Arc<Mutex<Vec<u8>>>);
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
    pub fn dispatch(&self) -> Dispatch {
        let writer = self.clone();
        Dispatch::new(
            tracing_subscriber::fmt()
                .with_env_filter("off,rs_pass_health=trace")
                .with_ansi(false)
                .without_time()
                .with_writer(move || writer.clone())
                .finish(),
        )
    }
    pub fn text(&self) -> String {
        String::from_utf8(self.0.lock().expect("log buffer").clone()).expect("UTF-8 log")
    }
}

pub fn assert_events(text: &str, events: &[(&str, &str, Option<&str>)]) {
    let lines: Vec<_> = text.lines().collect();
    assert_eq!(lines.len(), events.len(), "{text}");
    for (line, (operation, outcome, cause)) in lines.iter().zip(events) {
        let (level, fields) = line
            .split_once("rs_pass_health::operation_log: ")
            .expect("health target");
        assert_eq!(level.trim(), if cause.is_some() { "WARN" } else { "DEBUG" });
        let suffix = cause.map_or_else(String::new, |cause| format!(" cause=\"{cause}\""));
        assert_eq!(
            fields,
            format!("health operation {outcome} operation=\"{operation}\"{suffix}")
        );
    }
}
