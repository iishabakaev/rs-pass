use serde_json::{Value, json};

use super::*;
use crate::{Call, Request};

fn payload() -> Value {
    json!({"version":"1.2.3", "entries":[{
        "at":1_800_000_000_000_u64, "event":"request_failed", "method":"fill", "code":"timeout"
    }]})
}

#[test]
fn diagnostic_wire_accepts_bounded_typed_snapshots_and_clearing() {
    let mut params = payload();
    params["version"] = json!("65535.65535.65535.65535");
    params["entries"][0]["at"] = json!(MAX_SAFE_INTEGER);
    let request: Request = serde_json::from_value(json!({
        "id":1, "method":"diagnostics_push", "params":params
    }))
    .expect("request");
    let Call::DiagnosticsPush(mut snapshot) = request.call else {
        panic!("diagnostics call")
    };
    assert!(snapshot.is_valid());
    assert_eq!(serde_json::to_value(&snapshot).expect("json"), params);
    snapshot.entries = vec![snapshot.entries[0].clone(); MAX_DIAGNOSTIC_ENTRIES];
    assert!(snapshot.is_valid());
    snapshot.entries.clear();
    assert!(snapshot.is_valid(), "empty snapshots clear previous events");
}

#[test]
fn diagnostic_wire_rejects_text_injection_and_unknown_fields() {
    let cases = [
        ("version", json!("1.2.3\nprivate-secret")),
        ("version", json!("65536")),
        ("version", json!("1.2.3.4.5")),
        ("version", json!("1..2")),
        ("version", json!("+1")),
        ("version", json!("000001")),
        ("unexpected", json!("private-secret")),
    ];
    for (field, value) in cases {
        let mut params = payload();
        params[field] = value;
        assert!(
            !serde_json::from_value::<DiagnosticSnapshot>(params)
                .is_ok_and(|snapshot| snapshot.is_valid())
        );
    }
    for (field, value) in [
        ("event", json!("private-secret")),
        ("method", json!("https://private.example")),
        ("method", json!("diagnostics_push")),
        ("method", json!("agent_search")),
        ("method", json!("agent_run")),
        ("method", json!("agent_create")),
        ("method", json!("agent_fill")),
        ("code", json!("private-secret")),
        ("message", json!("private-secret")),
        ("at", json!(0)),
        ("at", json!(MAX_SAFE_INTEGER + 1)),
    ] {
        let mut params = payload();
        params["entries"][0][field] = value;
        assert!(
            !serde_json::from_value::<DiagnosticSnapshot>(params)
                .is_ok_and(|snapshot| snapshot.is_valid())
        );
    }
}

#[test]
fn diagnostic_snapshots_reject_excess_entries_and_invalid_disconnects() {
    let mut snapshot: DiagnosticSnapshot = serde_json::from_value(payload()).expect("snapshot");
    snapshot.entries = vec![snapshot.entries[0].clone(); MAX_DIAGNOSTIC_ENTRIES + 1];
    assert!(!snapshot.is_valid());
    snapshot.entries.truncate(1);
    let entry = snapshot.entries.first_mut().expect("entry");
    entry.event = DiagnosticEvent::Disconnected;
    entry.code = DiagnosticCode::HostMissing;
    assert!(!snapshot.is_valid(), "disconnect has no method");
    snapshot.entries[0].method = None;
    assert!(snapshot.is_valid());
    snapshot.entries[0].code = DiagnosticCode::Timeout;
    assert!(!snapshot.is_valid(), "disconnect code must be classified");
    snapshot.entries[0].event = DiagnosticEvent::RequestFailed;
    assert!(
        !snapshot.is_valid(),
        "failed request must name a known method"
    );
}

#[test]
fn extension_reports_use_the_same_public_codes_as_popup_failures() {
    #[derive(serde::Deserialize)]
    struct Case {
        entry: DiagnosticEntry,
        expected: Option<String>,
    }
    let cases: Vec<Case> = serde_json::from_str(include_str!("codes.json")).expect("code contract");
    for case in cases {
        assert_eq!(case.entry.diagnostic_code(), case.expected);
    }
    let mut invalid: DiagnosticSnapshot = serde_json::from_value(payload()).expect("snapshot");
    invalid.entries[0].event = DiagnosticEvent::Disconnected;
    assert_eq!(invalid.entries[0].diagnostic_code(), None);
}
