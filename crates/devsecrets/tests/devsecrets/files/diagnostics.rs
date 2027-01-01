use std::io::{self, Write};
use std::sync::{Arc, Mutex};

use tracing::Dispatch;

use super::*;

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
                .with_env_filter("off,rs_pass_devsecrets=trace")
                .with_ansi(false)
                .without_time()
                .with_writer(move || writer.clone())
                .finish(),
        )
    }

    fn text(&self) -> String {
        String::from_utf8(self.0.lock().expect("log buffer").clone()).expect("UTF-8 logs")
    }
}

#[test]
fn transformations_log_outcomes_without_document_or_recipient_data() -> Result<()> {
    let ring = Ring::new()?;
    let colleague = Ring::new()?;
    let public = colleague.user.public_key()?;
    let public_text = public.to_text();
    let capture = Capture::default();
    let encrypted = tracing::dispatcher::with_default(&capture.dispatch(), || {
        let encrypted = encrypt(ENV.as_bytes(), Format::Env, &vault_only(), &ring)?;
        let plain = decrypt(&encrypted, Format::Env, &ring, false)?;
        assert_eq!(plain.as_slice(), ENV.as_bytes());
        assert_eq!(
            reencrypt(&encrypted, &plain, Format::Env, &ring)?,
            encrypted
        );
        let updated = update_keys(&encrypted, Format::Env, &[public], &[], &ring)?;
        let rotated = rotate(&updated, Format::Env, &ring)?;
        let values = env_values(&rotated, Format::Env, &colleague)?;
        assert!(
            values
                .iter()
                .any(|(k, v)| k == "API_KEY" && **v == "abc123")
        );
        Ok::<_, Error>(rotated)
    })?;

    let logged = capture.text();
    for operation in [
        "encrypt",
        "decrypt",
        "reencrypt",
        "update_keys",
        "rotate",
        "env_values",
    ] {
        let lines: Vec<_> = logged
            .lines()
            .filter(|l| l.contains(&format!("operation=\"{operation}\"")))
            .collect();
        assert_eq!(lines.len(), 2, "one start and one outcome per operation");
        assert!(
            lines
                .iter()
                .any(|l| l.contains("DEBUG") && l.contains("started"))
        );
        assert!(
            lines
                .iter()
                .any(|l| l.contains("DEBUG") && l.contains("succeeded"))
        );
        assert!(lines.iter().all(|l| l.contains("format=Env")));
    }
    assert_eq!(logged.lines().count(), 12);
    let fingerprint = rs_pass_devsecrets::recipients(&encrypted, Format::Env)?
        .into_iter()
        .find_map(|r| match r {
            rs_pass_devsecrets::RecipientInfo::User { fingerprint } => Some(fingerprint),
            rs_pass_devsecrets::RecipientInfo::Vault { .. } => None,
        })
        .ok_or(Error::NoRecipient)?;
    for private in [
        "API_KEY",
        "DB_URL",
        "abc123",
        "postgres://u:p@h/db",
        "ENC[",
        "rs_pass=",
        &public_text,
        &fingerprint,
        &ring.vault.to_string(),
        &format!("{:?}", ring.keys),
    ] {
        assert!(
            !logged.contains(private),
            "protected fixture entered the log"
        );
    }
    Ok(())
}

#[test]
fn failed_transformations_keep_causes_and_exclude_error_paths_and_references() -> Result<()> {
    let ring = Ring::new()?;
    let stranger = Ring::new()?;
    let input = br#"{"private_property":"private_value","private_ref":"rs-pass://private_vault/private_item/private_field"}"#;
    let encrypted = encrypt(input, Format::Json, &vault_only(), &ring)?;
    let mut tampered: serde_json::Value = serde_json::from_slice(&encrypted).expect("JSON");
    tampered["private_added_property"] = "private_added_value".into();
    let tampered = serde_json::to_vec(&tampered).expect("JSON");
    let mut missing: serde_json::Value = serde_json::from_slice(&encrypted).expect("JSON");
    missing
        .as_object_mut()
        .expect("object")
        .remove("private_property");
    let missing = serde_json::to_vec(&missing).expect("JSON");
    let capture = Capture::default();
    tracing::dispatcher::with_default(&capture.dispatch(), || {
        assert!(matches!(
            encrypt(&encrypted, Format::Json, &vault_only(), &ring),
            Err(Error::AlreadyEncrypted)
        ));
        assert!(matches!(
            decrypt(&encrypted, Format::Json, &stranger, false),
            Err(Error::NoRecipient)
        ));
        assert!(matches!(
            decrypt(&missing, Format::Json, &ring, false),
            Err(Error::Integrity)
        ));
        assert!(
            matches!(decrypt(&tampered, Format::Json, &ring, false), Err(Error::PlaintextValue(path)) if path.contains("private_added_property"))
        );
        assert!(
            matches!(decrypt(&encrypted, Format::Json, &ring, true), Err(Error::Reference(reference)) if reference.contains("private_item"))
        );
        assert!(matches!(
            reencrypt(&encrypted, b"{private_bad_json", Format::Json, &ring),
            Err(Error::Parse { .. })
        ));
        assert!(matches!(
            rotate(input, Format::Json, &ring),
            Err(Error::NotEncrypted)
        ));
        assert!(matches!(
            update_keys(
                input,
                Format::Json,
                &[],
                &["private_fingerprint".into()],
                &ring
            ),
            Err(Error::NotEncrypted)
        ));
        assert!(matches!(
            env_values(&encrypted, Format::Json, &ring),
            Err(Error::Reference(_))
        ));
        assert!(
            matches!(encrypt(b"private_date = 1979-05-27T07:32:00Z\n", Format::Toml, &vault_only(), &ring), Err(Error::Unsupported(path)) if path.contains("private_date"))
        );
    });
    let logged = capture.text();
    assert_eq!(
        logged
            .lines()
            .filter(|l| l.contains("WARN") && l.contains("failed"))
            .count(),
        10
    );
    assert!(!logged.contains("succeeded"));
    for cause in [
        "already_encrypted",
        "not_encrypted",
        "no_recipient",
        "integrity",
        "plaintext_value",
        "reference",
        "parse",
        "unsupported",
    ] {
        assert!(
            logged.contains(&format!("cause=\"{cause}\"")),
            "missing cause {cause}"
        );
    }
    for private in ["private_", "rs-pass://", "1979-05-27", "ENC["] {
        assert!(!logged.contains(private), "error payload entered the log");
    }
    Ok(())
}
