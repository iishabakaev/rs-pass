//! Generation results and validation errors retain their behavior without entering logs.

use std::io::{self, Write};
use std::sync::{Arc, Mutex};

use rs_pass_generator::{Error, PassphraseRules, PasswordRules, passphrase, password, strength};
use secrecy::ExposeSecret;
use tracing::Dispatch;

const PRIVATE: &str = "private-generator-separator-and-user.example";
// Scoped subscribers rebuild tracing's process-wide callsite interest cache.
static CAPTURE_LOCK: Mutex<()> = Mutex::new(());

#[test]
fn generation_keeps_requested_secrets_out_of_exact_operation_events() {
    let _lock = CAPTURE_LOCK.lock().expect("capture lock");
    let capture = Capture::default();
    let dispatch = capture.dispatch();
    let (generated, phrase) = tracing::dispatcher::with_default(&dispatch, || {
        let rules = PasswordRules {
            length: 64,
            avoid_ambiguous: true,
            ..PasswordRules::default()
        };
        let generated = password(&rules).expect("password");
        let text = generated.expose_secret();
        assert_eq!(text.len(), 64);
        assert!(text.chars().any(|c| c.is_ascii_lowercase()));
        assert!(text.chars().any(|c| c.is_ascii_uppercase()));
        assert!(text.chars().any(|c| c.is_ascii_digit()));
        assert!(text.chars().any(|c| "!@#$%^&*()-_=+[]{};:,.?/".contains(c)));
        assert!(!text.chars().any(|c| "Il1O0".contains(c)));
        let phrase_rules = PassphraseRules {
            words: 3,
            separator: PRIVATE.into(),
            capitalize: true,
        };
        let phrase = passphrase(&phrase_rules).expect("passphrase");
        let words: Vec<_> = phrase.expose_secret().split(PRIVATE).collect();
        assert_eq!(words.len(), 3);
        for word in words {
            assert!(word.starts_with(|c: char| c.is_ascii_uppercase()));
            assert!(
                include_str!("../data/eff_large_wordlist.txt")
                    .lines()
                    .any(|entry| entry == word.to_ascii_lowercase())
            );
        }
        // These computations must not add events, including inside health analysis.
        let _ = strength(&generated, &[PRIVATE]);
        let _ = strength(&phrase, &[PRIVATE]);
        let _ = rules.entropy_bits();
        let _ = phrase_rules.entropy_bits();
        (generated, phrase)
    });
    let text = capture.text();
    assert_events(
        &text,
        &[
            ("password", "started", None),
            ("password", "succeeded", None),
            ("passphrase", "started", None),
            ("passphrase", "succeeded", None),
        ],
    );
    for secret in [PRIVATE, generated.expose_secret(), phrase.expose_secret()] {
        assert!(!text.contains(secret), "generated data entered diagnostics");
    }
}

#[test]
fn invalid_rules_keep_original_errors_without_rules_or_descriptions_in_events() {
    let _lock = CAPTURE_LOCK.lock().expect("capture lock");
    let capture = Capture::default();
    let dispatch = capture.dispatch();
    tracing::dispatcher::with_default(&dispatch, || {
        let none = PasswordRules {
            lowercase: false,
            uppercase: false,
            digits: false,
            symbols: false,
            ..PasswordRules::default()
        };
        assert_eq!(
            password(&none).expect_err("no classes"),
            Error::Rules("no character class enabled")
        );
        for length in [3, 1025] {
            let rules = PasswordRules {
                length,
                ..PasswordRules::default()
            };
            assert_eq!(
                password(&rules).expect_err("invalid length"),
                Error::Rules("length out of range")
            );
        }
        for words in [0, 2, 21] {
            let rules = PassphraseRules {
                words,
                separator: PRIVATE.into(),
                capitalize: true,
            };
            assert_eq!(
                passphrase(&rules).expect_err("invalid word count"),
                Error::Rules("word count out of range")
            );
        }
    });
    let text = capture.text();
    let mut expected = Vec::new();
    for operation in [
        "password",
        "password",
        "password",
        "passphrase",
        "passphrase",
        "passphrase",
    ] {
        expected.extend([
            (operation, "started", None),
            (operation, "failed", Some("rules")),
        ]);
    }
    assert_events(&text, &expected);
    for private in [
        PRIVATE,
        "no character class enabled",
        "length out of range",
        "word count out of range",
    ] {
        assert!(!text.contains(private), "rule data entered diagnostics");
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
                .with_env_filter("off,rs_pass_generator=trace")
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
            .split_once("rs_pass_generator::operation_log: ")
            .expect("generator target");
        assert_eq!(level.trim(), if cause.is_some() { "WARN" } else { "DEBUG" });
        let suffix = cause.map_or_else(String::new, |cause| format!(" cause=\"{cause}\""));
        assert_eq!(
            fields,
            format!("generator operation {outcome} operation=\"{operation}\"{suffix}")
        );
    }
}
