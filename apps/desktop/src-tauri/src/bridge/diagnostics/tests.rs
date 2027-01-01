use rs_pass_bridge::{Browser, DiagnosticSnapshot, ErrorCode};
use serde_json::json;

use super::{ExtensionDiagnostics, MAX_INSTALLATIONS};
use crate::prefs::PairedExtension;

fn pairing(id: usize) -> PairedExtension {
    PairedExtension {
        origin: "chrome-extension://private-origin".into(),
        browser: "private browser label".into(),
        paired_at: 0,
        token_hash: format!("private-token-hash-{id}"),
    }
}

fn snapshot(version: &str) -> DiagnosticSnapshot {
    serde_json::from_value(json!({"version":version, "entries":[{
        "at":1_800_000_000_000_u64, "event":"request_failed", "method":"fill", "code":"timeout"
    }]}))
    .expect("snapshot")
}

#[test]
fn snapshots_replace_per_installation_and_evict_the_oldest_at_the_limit() {
    let store = ExtensionDiagnostics::default();
    let paired: Vec<_> = (0..=MAX_INSTALLATIONS).map(pairing).collect();
    for installation in &paired {
        store
            .push(
                installation.token_hash.clone(),
                Browser::Chrome,
                snapshot("1.2.3"),
            )
            .expect("snapshot");
    }
    assert!(
        store
            .render(&paired[..1])
            .contains("extension diagnostics: none")
    );
    let report = store.render(&paired);
    assert_eq!(report.matches("== extension ").count(), MAX_INSTALLATIONS);
    for private in [
        "private-origin",
        "private browser label",
        "private-token-hash",
    ] {
        assert!(!report.contains(private), "report exposes {private}");
    }
    let latest = &paired[1];
    let mut replacement = snapshot("2.0");
    replacement.entries.clear();
    store
        .push(latest.token_hash.clone(), Browser::Firefox, replacement)
        .expect("replace");
    let report = store.render(&paired[1..2]);
    assert!(
        report.contains("extension 1 (firefox, version 2.0)"),
        "{report}"
    );
    assert!(
        report.contains("events: none") && !report.contains("timeout"),
        "{report}"
    );
    assert_eq!(
        store.render(&paired).matches("== extension ").count(),
        MAX_INSTALLATIONS
    );
    store.remove(&latest.token_hash);
    assert!(
        store
            .render(&paired[1..2])
            .contains("extension diagnostics: none")
    );
}

#[test]
fn rejected_snapshots_leave_the_previous_snapshot_unchanged() {
    let store = ExtensionDiagnostics::default();
    let paired = [pairing(0)];
    let hash = &paired[0].token_hash;
    store
        .push(hash.clone(), Browser::Chrome, snapshot("1.2.3"))
        .expect("snapshot");
    for (browser, version) in [
        (Browser::Chrome, "1.2.3\nprivate-secret"),
        (Browser::Agent, "2.0"),
    ] {
        assert_eq!(
            store.push(hash.clone(), browser, snapshot(version)),
            Err(ErrorCode::InvalidRequest)
        );
    }
    let report = store.render(&paired);
    assert!(report.contains("version 1.2.3"), "{report}");
    assert!(!report.contains("private-secret"), "{report}");
    assert!(store.render(&[]).contains("extension diagnostics: none"));
}

#[test]
fn extension_report_keeps_public_request_and_disconnect_codes_without_pairing_data() {
    let store = ExtensionDiagnostics::default();
    let paired = [pairing(0)];
    let snapshot = serde_json::from_value(json!({"version":"1.2.3", "entries":[
        {"at":1, "event":"request_failed", "method":"fill", "code":"timeout"},
        {"at":2, "event":"disconnected", "method":null, "code":"host_missing"},
        {"at":3, "event":"request_failed", "method":"suggest", "code":"locked"},
        {"at":4, "event":"request_failed", "method":"search", "code":"not_paired"}
    ]}))
    .expect("snapshot from an older extension");
    store
        .push(paired[0].token_hash.clone(), Browser::Chrome, snapshot)
        .expect("snapshot");
    let report = store.render(&paired);
    assert!(report.contains("[EXT-FILL-BRIDGE-TIMEOUT]"));
    assert!(report.contains("[EXT-CONNECT-HOST-MISSING]"));
    assert_eq!(report.matches("[EXT-").count(), 2, "{report}");
    assert!(!report.contains("private"), "{report}");
}
