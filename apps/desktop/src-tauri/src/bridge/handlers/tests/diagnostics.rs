use serde_json::{Value, json};

use super::{approve_pairing, call_with, peer};
use crate::commands::tests::session;

fn request(token: &Value, version: &str) -> Value {
    json!({"id":1, "method":"diagnostics_push", "token":token, "params":{
        "version":version, "entries":[{
            "at":1_800_000_000_000_u64, "event":"request_failed", "method":"passkey_get", "code":"timeout"
        }]
    }})
}

#[test]
fn only_paired_installations_push_even_while_locked_and_revocation_hides_their_snapshots() {
    let dir = tempfile::tempdir().expect("tempdir");
    let s = session(&dir);
    let first = approve_pairing(&s, &peer()).expect("pairing");
    let second = approve_pairing(&s, &peer()).expect("pairing");
    let call = |request| call_with(&s, &|_, _| None, request);
    for token in [Value::Null, json!("forged-token")] {
        assert_eq!(call(request(&token, "1.0"))["error"]["code"], "not_paired");
    }
    assert!(
        call(request(&json!(first), "1.2.3"))
            .get("result")
            .is_some()
    );
    assert!(
        call(request(&json!(second), "2.3.4"))
            .get("result")
            .is_some()
    );
    let paired = s.prefs.get().extension_origins;
    assert_eq!(
        s.extension_diagnostics
            .render(&paired)
            .matches("== extension ")
            .count(),
        2
    );
    let mut clear = request(&json!(first), "1.2.3");
    clear["params"]["entries"] = json!([]);
    assert!(call(clear).get("result").is_some());
    let report = s.extension_diagnostics.render(&paired);
    assert!(
        report.contains("version 2.3.4") && report.contains("events: none"),
        "{report}"
    );
    s.prefs
        .update(|p| p.extension_origins.retain(|p| p.token_hash != first.hash()))
        .expect("unpair");
    let report = s
        .extension_diagnostics
        .render(&s.prefs.get().extension_origins);
    assert!(
        !report.contains("version 1.2.3") && report.contains("version 2.3.4"),
        "{report}"
    );
    assert_eq!(
        call(request(&json!(first), "3.0"))["error"]["code"],
        "not_paired"
    );
    let invalid = request(&json!(second), "1.2.3\nprivate-secret");
    assert_eq!(call(invalid)["error"]["code"], "invalid_request");
    assert!(
        !s.extension_diagnostics
            .render(&s.prefs.get().extension_origins)
            .contains("private-secret")
    );
}
