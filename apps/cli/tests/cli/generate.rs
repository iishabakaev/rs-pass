use predicates::prelude::*;

use crate::bare;

fn stdout(args: &[&str]) -> String {
    let output = bare()
        .arg("generate")
        .args(args)
        .assert()
        .success()
        .stderr(predicate::str::starts_with("strength: "))
        .get_output()
        .clone();
    String::from_utf8(output.stdout).expect("utf-8 stdout")
}

#[test]
fn password_honours_length_and_charset() {
    let password = stdout(&["--length", "32", "--no-symbols"]);
    let password = password.trim_end();
    assert_eq!(password.len(), 32);
    assert!(password.chars().all(|c| c.is_ascii_alphanumeric()));
}

#[test]
fn passphrase_uses_word_count_and_separator() {
    let phrase = stdout(&["--passphrase", "--words", "4", "--separator", "_"]);
    let words: Vec<&str> = phrase.trim_end().split('_').collect();
    assert_eq!(words.len(), 4);
    assert!(words.iter().all(|w| !w.is_empty()));
}

#[test]
fn passphrase_flags_need_passphrase() {
    bare().args(["generate", "--words", "4"]).assert().code(2);
}

#[test]
fn reports_exact_bits_beyond_estimator_cap() {
    let long = bare()
        .args(["generate", "--length", "128"])
        .assert()
        .success()
        .get_output()
        .clone();
    let stderr = String::from_utf8(long.stderr).expect("utf-8 stderr");
    let bits: f64 = stderr
        .split(", ")
        .nth(1)
        .and_then(|s| s.split(' ').next())
        .and_then(|n| n.parse().ok())
        .expect("bits in stderr");
    assert!(bits > 700.0, "{stderr}");
    bare()
        .args(["generate", "--passphrase", "--words", "4"])
        .assert()
        .stderr(predicate::str::contains(", 52 bits (generated)"));
}
