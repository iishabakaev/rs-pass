use std::io::{self, Write};
use std::sync::{Arc, Mutex};

use rs_pass_devsecrets::{Format, ansible_vault_import};
use tracing::Dispatch;

use super::*;

const INLINE: &str = include_str!("../../fixtures/ansible/inline.yaml");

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

fn capture<T>(action: impl FnOnce() -> T) -> (T, String) {
    let buffer = Capture::default();
    let writer = buffer.clone();
    let dispatch = Dispatch::new(
        tracing_subscriber::fmt()
            .with_env_filter("off,rs_pass_devsecrets=trace")
            .with_ansi(false)
            .without_time()
            .with_writer(move || writer.clone())
            .finish(),
    );
    let result = tracing::dispatcher::with_default(&dispatch, action);
    let text = String::from_utf8(buffer.0.lock().expect("log buffer").clone()).expect("UTF-8");
    (result, text)
}

fn assert_private(logged: &str) {
    for private in [
        "fixture-password-1",
        "private-",
        "db_password",
        "hunter2",
        "abc123",
        "credential",
        "123",
        "first",
        "second",
        "lookup",
        "TOKEN",
        "untagged",
        "$ANSIBLE_VAULT",
        "!vault",
        "prod",
        "393838646634313634623935",
    ] {
        assert!(!logged.contains(private), "Ansible data entered the log");
    }
}

fn assert_outcome(logged: &str, operation: &str, format: &str, cause: Option<&str>) {
    let lines: Vec<_> = logged
        .lines()
        .filter(|line| line.contains(&format!("operation=\"{operation}\"")))
        .collect();
    assert_eq!(lines.len(), 2, "one start and one outcome");
    assert!(lines[0].contains("DEBUG") && lines[0].contains("started"));
    let outcome = lines[1];
    if let Some(cause) = cause {
        assert!(outcome.contains("WARN") && outcome.contains("failed"));
        assert!(outcome.contains(&format!("cause=\"{cause}\"")));
    } else {
        assert!(outcome.contains("DEBUG") && outcome.contains("succeeded"));
    }
    assert!(lines.iter().all(|line| line.contains(format)));
    assert_private(logged);
}

#[test]
fn ansible_diagnostics_keep_decrypted_bytes_and_exclude_foreign_document_data() -> Result<()> {
    for encrypted in [V11, V12] {
        let (plain, logged) = capture(|| ansible_vault_decrypt(encrypted, &password()));
        assert_eq!(plain?.as_slice(), PLAIN);
        assert_outcome(&logged, "ansible_decrypt", "format=Binary", None);
        assert_eq!(logged.lines().count(), 2);
    }
    let labeled = core::str::from_utf8(V12)
        .expect("UTF-8 fixture")
        .replace("prod", "private-label");
    let (plain, logged) =
        capture(|| ansible_vault_import(labeled.as_bytes(), &password(), Format::Yaml));
    assert_eq!(plain?.as_slice(), PLAIN);
    assert_outcome(&logged, "ansible_import", "format=Yaml", None);
    assert_outcome(&logged, "ansible_decrypt", "format=Binary", None);
    let inline = INLINE
        .replace("prod", "private-label")
        .replace("visible", "https://private-host/private-path");
    let (plain, logged) =
        capture(|| ansible_vault_import(inline.as_bytes(), &password(), Format::Yaml));
    let plain = String::from_utf8(plain?.to_vec()).expect("UTF-8 YAML");
    assert!(plain.contains("https://private-host/private-path"));
    assert!(plain.contains("credential: \"123\""));
    assert!(plain.contains("{{ lookup('env', 'TOKEN') }}"));
    assert!(!plain.contains("!vault"));
    assert_outcome(&logged, "ansible_import", "format=Yaml", None);
    assert_eq!(
        logged
            .lines()
            .filter(|line| line.contains("succeeded"))
            .count(),
        6,
        "five scalar decryptions and one complete import"
    );
    Ok(())
}

#[test]
fn ansible_diagnostics_keep_failures_and_distinguish_scalar_from_import_success() {
    let wrong = SecretString::from("private-wrong-password");
    let (result, logged) = capture(|| ansible_vault_decrypt(V11, &wrong));
    assert!(matches!(result, Err(Error::Integrity)));
    assert_outcome(
        &logged,
        "ansible_decrypt",
        "format=Binary",
        Some("integrity"),
    );
    let (result, logged) = capture(|| {
        ansible_vault_decrypt(
            b"$ANSIBLE_VAULT;private-version;AES256;private-label\n00",
            &password(),
        )
    });
    assert!(matches!(result, Err(Error::Parse { .. })));
    assert_outcome(&logged, "ansible_decrypt", "format=Binary", Some("parse"));
    let (result, logged) =
        capture(|| ansible_vault_import(INLINE.as_bytes(), &wrong, Format::Yaml));
    assert!(matches!(result, Err(Error::Integrity)));
    assert_outcome(&logged, "ansible_import", "format=Yaml", Some("integrity"));
    assert_outcome(
        &logged,
        "ansible_decrypt",
        "format=Binary",
        Some("integrity"),
    );
    let (result, logged) =
        capture(|| ansible_vault_import(INLINE.as_bytes(), &password(), Format::Json));
    assert!(matches!(
        result,
        Err(Error::Parse {
            format: Format::Json,
            ..
        })
    ));
    assert_outcome(&logged, "ansible_import", "format=Json", Some("parse"));
    assert_eq!(logged.lines().count(), 2);

    let binary = include_str!("../../fixtures/ansible/non-utf8.vault");
    let mut scalar = String::new();
    for line in binary.lines() {
        scalar.push_str("  ");
        scalar.push_str(line);
        scalar.push('\n');
    }
    let inline = format!("private-property: !vault |\n{scalar}");
    let (result, logged) =
        capture(|| ansible_vault_import(inline.as_bytes(), &password(), Format::Yaml));
    assert!(matches!(result, Err(Error::Parse { .. })));
    assert_outcome(&logged, "ansible_import", "format=Yaml", Some("parse"));
    assert_outcome(&logged, "ansible_decrypt", "format=Binary", None);
    assert!(!logged.contains("not UTF-8"));
}
