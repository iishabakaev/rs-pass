//! Malformed, oversized and adversarial input.

use proptest::prelude::*;
use rs_pass_import_export::{Error, Format, import};
use serde_json::{Value, json};

use super::{FIXTURE, TestResult, has_warning, options, run};

#[test]
fn malformed_input_is_an_error() {
    let truncated = FIXTURE.get(..FIXTURE.len() / 2).unwrap_or_default();
    let wrong_type = br#"{"version":{"major":1,"minor":0},"exporterRpId":"x","exporterDisplayName":"x","timestamp":"now","accounts":[]}"#;
    let bad_b64 = br#"{"version":{"major":1,"minor":0},"exporterRpId":"x","exporterDisplayName":"x","timestamp":0,"accounts":[{"id":"!!","username":"","email":"","collections":[],"items":[]}]}"#;
    for input in [&b""[..], b"not json", truncated, wrong_type, bad_b64] {
        assert!(matches!(
            run(input),
            Err(Error::Parse {
                format: Format::Cxf,
                ..
            })
        ));
    }
    let v2 = br#"{"version":{"major":2,"minor":0},"exporterRpId":"x","exporterDisplayName":"x","timestamp":0,"accounts":[]}"#;
    assert!(matches!(run(v2), Err(Error::Unsupported { .. })));
}

#[test]
fn bad_credentials_warn_instead_of_failing() -> TestResult {
    let cxf = json!({
        "version": {"major": 1, "minor": 0},
        "exporterRpId": "x.example", "exporterDisplayName": "X", "timestamp": 0,
        "accounts": [{"id": "AA", "username": "", "email": "", "collections": [], "items": [{
            "id": "AQ", "title": "odd",
            "credentials": [
                {"type": "passkey", "credentialId": "AQ", "rpId": "a.example", "username": "u",
                 "userDisplayName": "", "userHandle": "AQ", "key": "AAAA"},
                {"type": "totp", "secret": "JBSWY3DP", "period": 30, "digits": 6, "algorithm": "md5"},
                {"type": "future-thing", "extra": {"fieldType": "string", "value": "kept"}},
                {"type": "item-reference", "reference": {"item": "AQ"}},
                {"type": "custom-fields", "fields": [
                    {"fieldType": "future-type", "value": "odd but kept"},
                    {"fieldType": "boolean", "value": "maybe"},
                ]},
            ],
        }]}],
    });
    let imported = run(cxf.to_string().as_bytes())?;
    assert!(has_warning(&imported, "odd", "passkey skipped"));
    assert!(has_warning(&imported, "odd", "TOTP not imported"));
    assert!(has_warning(&imported, "odd", "future-thing"));
    assert!(has_warning(&imported, "odd", "link to another item"));
    assert!(has_warning(
        &imported,
        "odd",
        "custom field of unknown type"
    ));
    let values: Vec<&str> = imported.items[0]
        .custom
        .iter()
        .map(|f| f.value.expose())
        .collect();
    for kept in ["kept", "odd but kept", "maybe"] {
        assert!(values.contains(&kept), "{values:?}");
    }
    Ok(())
}

/// JSON and CSV parse trees grow to many times the input; oversized files are refused first.
#[test]
fn oversized_text_input_is_refused() {
    let mut big = b"[".to_vec();
    big.resize(64 * 1024 * 1024 + 1, b' ');
    for format in [Format::Cxf, Format::BitwardenJson, Format::ChromeCsv] {
        let err = import(format, &big, &options()).err();
        assert!(
            matches!(&err, Some(Error::Parse { reason, .. }) if reason.contains("64 MiB")),
            "{err:?}"
        );
    }
}

/// Tag dedupe was quadratic: ~0.5 MB of unique tags took seconds, tens of MB hours.
#[test]
fn many_tags_import_in_linear_time() -> TestResult {
    const N: usize = 100_000;
    let tags: Vec<String> = (0..N).map(|i| format!("t{i}")).collect();
    let collections: Vec<Value> = (0..N / 10)
        .map(|i| json!({"id": "AQ", "title": format!("c{i}"), "items": [{"item": "AQ"}]}))
        .collect();
    let cxf = json!({
        "version": {"major": 1, "minor": 0},
        "exporterRpId": "x.example", "exporterDisplayName": "X", "timestamp": 0,
        "accounts": [{"id": "AA", "username": "", "email": "", "collections": collections,
            "items": [{"id": "AQ", "title": "tagged", "tags": tags, "credentials": []}]}],
    });
    let started = std::time::Instant::now();
    let imported = run(cxf.to_string().as_bytes())?;
    assert!(started.elapsed() < std::time::Duration::from_secs(20));
    assert_eq!(imported.items[0].tags.len(), N + N / 10);
    Ok(())
}

proptest! {
    #[test]
    fn arbitrary_bytes_never_panic(bytes in prop::collection::vec(any::<u8>(), 0..512)) {
        let _ = run(&bytes);
    }
}
