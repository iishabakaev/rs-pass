use super::{FILE, LIMIT, failure_code, record, render};
use std::fs::{self, File};

#[test]
fn provider_failures_survive_reopen_with_bounded_private_storage() {
    let dir = tempfile::tempdir().expect("tempdir");
    assert!(render(dir.path()).contains("none"));
    assert!(!dir.path().join(FILE).exists());
    for status in 0..110 {
        record(dir.path(), "IOS", "KEYCHAIN", "OS", Some(status));
    }
    let text = fs::read_to_string(dir.path().join(FILE)).expect("store");
    assert_eq!(text.lines().count(), LIMIT);
    assert!(text.lines().next().expect("first").ends_with("OS 10"));
    assert!(text.lines().last().expect("last").ends_with("OS 109"));
    let report = render(dir.path());
    for line in text.lines() {
        let status = line.split_ascii_whitespace().last().expect("status");
        assert!(report.contains(&format!("{line} [IOS-UNLOCK-KC-{status}]")));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        assert_eq!(
            fs::metadata(dir.path().join(FILE))
                .expect("file")
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
    }
}

#[test]
fn reports_revalidate_storage_and_never_copy_arbitrary_messages() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join(FILE);
    // Oversized/corrupt capture, unknown tokens and status text must not reach the report.
    let mut text = "private-password https://private.example/ ".repeat(2000);
    text.push_str("\n1 IOS FILL STORAGE -\n2 IOS FILL private-password -\n");
    text.push_str("3 IOS FILL OS https://private.example/\n4 IOS FILL OS 123 extra\n");
    text.push_str("5 ANDROID PASSWORD_UNLOCK WRONG_KEY -\n");
    fs::write(&path, text).expect("capture");
    for (provider, step, cause) in [
        ("private-password", "FILL", "OS"),
        ("IOS", "https://private.example/", "OS"),
        ("IOS", "FILL", "private-password"),
        ("IOS\n9 IOS FILL OS -", "FILL", "OS"),
        ("IOS", "KEYCHAIN", "CANCELLED"),
    ] {
        record(dir.path(), provider, step, cause, None);
    }
    let report = render(dir.path());
    assert!(report.contains("1 IOS FILL STORAGE -"));
    assert!(report.contains("5 ANDROID PASSWORD_UNLOCK WRONG_KEY -"));
    assert!(!report.contains("private"));
    assert!(!report.contains("extra"));
    assert!(!report.contains("CANCELLED"));
    record(dir.path(), "IOS", "FILL", "OTHER", None);
    assert!(fs::metadata(path).expect("file").len() < 1024);
}

#[test]
fn busy_or_unavailable_storage_never_blocks_autofill_or_the_report() {
    let dir = tempfile::tempdir().expect("tempdir");
    record(dir.path(), "ANDROID", "FILL", "STORAGE", None);
    let before = fs::read(dir.path().join(FILE)).expect("file");
    let locked = File::open(dir.path().join(FILE)).expect("file");
    locked.lock().expect("lock");
    record(dir.path(), "ANDROID", "FILL", "OTHER", None);
    assert!(render(dir.path()).contains("unavailable"));
    drop(locked);
    assert_eq!(fs::read(dir.path().join(FILE)).expect("file"), before);
    let missing = dir.path().join("missing");
    record(&missing, "ANDROID", "FILL", "OTHER", None);
    assert!(!missing.exists());
}

#[test]
fn provider_ui_codes_match_reports_without_exposing_error_descriptions() {
    let dir = tempfile::tempdir().expect("tempdir");
    let failures = [
        ("IOS", "APP_GROUP", "OTHER", None, "IOS-OPEN-GROUP"),
        ("IOS", "KEYCHAIN", "OS", Some(-25308), "IOS-UNLOCK-KC-25308"),
        (
            "IOS",
            "PASSKEY_CREATE",
            "STORAGE",
            None,
            "IOS-PASSKEY-FFI-STORAGE",
        ),
        (
            "ANDROID",
            "PASSWORD_UNLOCK",
            "WRONG_KEY",
            None,
            "AND-UNLOCK-FFI-WRONGKEY",
        ),
        (
            "ANDROID",
            "BIOMETRIC_UNLOCK",
            "OS",
            Some(i32::MIN),
            "AND-UNLOCK-BIO-2147483648",
        ),
        (
            "ANDROID",
            "SAVE_LOGIN",
            "INVALID",
            None,
            "AND-SAVE-FFI-INVALID",
        ),
    ];
    for (provider, step, cause, status, expected) in failures {
        let shown = failure_code(provider, step, cause, status).expect("UI code");
        assert_eq!(shown, expected);
        assert!(
            shown
                .bytes()
                .all(|byte| byte.is_ascii_uppercase() || byte.is_ascii_digit() || byte == b'-')
        );
        record(dir.path(), provider, step, cause, status);
        assert!(render(dir.path()).contains(&format!("[{shown}]")));
        // A missing store must not prevent the UI from obtaining the same code.
        record(&dir.path().join("missing"), provider, step, cause, status);
        assert_eq!(failure_code(provider, step, cause, status), Some(shown));
    }
    for (provider, step, cause) in [
        ("IOS private-name", "FILL", "OS"),
        ("IOS", "FILL\nSAVE_LOGIN", "STORAGE"),
        ("ANDROID", "FILL", "https://private.example"),
        ("IOS", "KEYCHAIN", "CANCELLED"),
    ] {
        assert!(failure_code(provider, step, cause, None).is_none());
    }
}
