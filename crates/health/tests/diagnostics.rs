//! Diagnostics preserve health findings, range batching and all-or-nothing failures.

#[path = "diagnostics/support.rs"]
mod support;

use rs_pass_health::{Breached, Error, Options, Report, analyze, check_breaches};
use rs_pass_model::{Finding, ItemKind, Timestamp};

use support::{
    CAPTURE_LOCK, Capture, NOW, PRIVATE, Source, assert_events, assert_private, dismiss, hash,
    login,
};

#[test]
fn offline_diagnostics_preserve_findings_and_dismissals_without_item_data() {
    let _lock = CAPTURE_LOCK.lock().expect("capture lock");
    let capture = Capture::default();
    let dispatch = capture.dispatch();
    let first = login("password1");
    let mut second = login("password1");
    dismiss(&mut second, Finding::Weak);
    dismiss(&mut second, Finding::Old);
    dismiss(&mut second, Finding::Reused);
    let mut trashed = login("password1");
    trashed.deleted_at = Some(NOW);
    let mut items = [first, second, trashed];
    let report = tracing::dispatcher::with_default(&dispatch, || {
        analyze(&items, &Options::new(NOW)).expect("offline report")
    });
    let [first, second, _] = &items;
    assert_eq!(report.weak.len(), 1);
    assert_eq!(report.weak.first().expect("weak finding").item, first.id);
    assert_eq!(report.old.len(), 1);
    assert_eq!(report.old.first().expect("old finding").item, first.id);
    assert_eq!(report.old.first().expect("old finding").age_days, 1_000);
    let mut reused = report.reused.first().expect("reused group").clone();
    reused.sort();
    let mut expected = [first.id, second.id];
    expected.sort();
    assert_eq!(report.reused.len(), 1);
    assert_eq!(reused, expected);
    assert_eq!(report.insecure_urls, [first.id, second.id]);
    for item in &mut items {
        item.deleted_at = Some(NOW);
    }
    tracing::dispatcher::with_default(&dispatch, || {
        assert_eq!(
            analyze(&items, &Options::new(NOW)).unwrap(),
            Report::default()
        );
    });
    let text = capture.text();
    assert_events(
        &text,
        &[
            ("analyze", "started", None),
            ("analyze", "succeeded", None),
            ("analyze", "started", None),
            ("analyze", "succeeded", None),
        ],
    );
    assert_private(&text, &items, &["password1"]);
}

#[test]
fn breach_diagnostics_preserve_prefix_batching_hits_and_padding_without_hashes() {
    let _lock = CAPTURE_LOCK.lock().expect("capture lock");
    let capture = Capture::default();
    let dispatch = capture.dispatch();
    let mut dismissed = login("private-dismissed-password");
    dismiss(&mut dismissed, Finding::Breached);
    let mut trashed = login("private-trashed-password");
    trashed.deleted_at = Some(NOW);
    let items = [
        login("password"),
        login("password"),
        dismissed,
        trashed,
        login(""),
    ];
    let body = "0018A45C4D1DEF81644B54AB7F969B88D65:0\r\n\
        1E4C9B93F3F0682250B6CF8331B7EE68FD8:9659365\r\n";
    let source = Source {
        responses: [("5BAA6".into(), Ok(body.into()))].into(),
        ..Source::default()
    };
    let hits = tracing::dispatcher::with_default(&dispatch, || {
        check_breaches(&items, &source).expect("breach report")
    });
    let expected: Vec<_> = items
        .iter()
        .take(2)
        .map(|item| Breached {
            item: item.id,
            count: 9_659_365,
        })
        .collect();
    assert_eq!(hits, expected);
    assert_eq!(*source.asked.borrow(), ["5BAA6"]);
    let text = capture.text();
    assert_events(
        &text,
        &[
            ("check_breaches", "started", None),
            ("check_breaches", "succeeded", None),
        ],
    );
    assert_private(
        &text,
        &items,
        &[
            "password",
            "private-dismissed-password",
            "private-trashed-password",
        ],
    );
    assert!(!text.contains(body));
    assert!(!text.contains("9659365"));
}

#[test]
fn failed_later_breach_range_keeps_error_and_discards_partial_findings() {
    let _lock = CAPTURE_LOCK.lock().expect("capture lock");
    let capture = Capture::default();
    let dispatch = capture.dispatch();
    let mut passwords = [
        "private-first-password",
        "private-second-password",
        "private-third-password",
    ];
    passwords.sort_by_key(|password| hash(password));
    let items: Vec<_> = passwords.iter().map(|password| login(password)).collect();
    let hashes: Vec<_> = passwords.iter().map(|password| hash(password)).collect();
    let [first, second, third] = hashes.as_slice() else {
        panic!("three hashes")
    };
    let (first_prefix, first_suffix) = first.split_at(5);
    let second_prefix = second.get(..5).expect("prefix");
    let third_prefix = third.get(..5).expect("prefix");
    assert!(first_prefix < second_prefix && second_prefix < third_prefix);
    let error_payload = format!("{PRIVATE}: {first}: /private/path https://private-health.invalid");
    let source = Source {
        responses: [
            (first_prefix.into(), Ok(format!("{first_suffix}:42\n"))),
            (
                second_prefix.into(),
                Err(Error::Unavailable(error_payload.clone())),
            ),
        ]
        .into(),
        ..Source::default()
    };
    let result = tracing::dispatcher::with_default(&dispatch, || check_breaches(&items, &source));
    assert!(matches!(result, Err(Error::Unavailable(ref reason)) if reason == &error_payload));
    assert_eq!(*source.asked.borrow(), [first_prefix, second_prefix]);
    let text = capture.text();
    assert_events(
        &text,
        &[
            ("check_breaches", "started", None),
            ("check_breaches", "failed", Some("unavailable")),
        ],
    );
    assert_private(&text, &items, &passwords);
    assert!(!text.contains(&error_payload));
}

#[test]
fn malformed_breach_body_and_skipped_batch_keep_failure_and_empty_success() {
    let _lock = CAPTURE_LOCK.lock().expect("capture lock");
    let capture = Capture::default();
    let dispatch = capture.dispatch();
    let mut items = [login("password")];
    let body = format!("{PRIVATE}:not-a-count\n");
    let source = Source {
        responses: [("5BAA6".into(), Ok(body.clone()))].into(),
        ..Source::default()
    };
    tracing::dispatcher::with_default(&dispatch, || {
        assert!(matches!(
            check_breaches(&items, &source),
            Err(Error::Response)
        ));
        dismiss(items.first_mut().expect("login"), Finding::Breached);
        assert_eq!(check_breaches(&items, &source).unwrap(), []);
        // A later password change reactivates the dismissed finding.
        let ItemKind::Login(login) = &mut items.first_mut().expect("login").kind else {
            panic!("login")
        };
        login
            .password_history
            .push(rs_pass_model::PasswordHistoryEntry {
                password: rs_pass_model::SecretText::from(PRIVATE.to_owned()),
                replaced: Timestamp(NOW.0 + 1),
            });
        assert!(matches!(
            check_breaches(&items, &source),
            Err(Error::Response)
        ));
    });
    assert_eq!(*source.asked.borrow(), ["5BAA6", "5BAA6"]);
    let text = capture.text();
    assert_events(
        &text,
        &[
            ("check_breaches", "started", None),
            ("check_breaches", "failed", Some("response")),
            ("check_breaches", "started", None),
            ("check_breaches", "succeeded", None),
            ("check_breaches", "started", None),
            ("check_breaches", "failed", Some("response")),
        ],
    );
    assert_private(&text, &items, &["password"]);
    assert!(!text.contains(&body));
}
