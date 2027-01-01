//! Transport diagnostics preserve P2P protocol outcomes and exclude private protocol data.

#[path = "transport_diagnostics/support.rs"]
mod support;

use rs_pass_model::DeviceId;
use rs_pass_sync_client::{Error, Transport as _};
use rs_pass_sync_proto::Cursor;
use std::collections::BTreeMap;
use support::{CAPTURE_LOCK, Call, Capture, Fixture, assert_events, node, reader, shutdown};

#[test]
fn operations_keep_join_bytes_paginated_logs_cache_and_noop_writes() {
    let _capture_lock = CAPTURE_LOCK.lock().expect("capture lock");
    let capture = Capture::default();
    let dispatch = capture.dispatch();
    let fixture = Fixture::new();
    let reader = reader();
    let source = fixture.source(&reader);
    let calls = source.calls.clone();
    let server = node(source);
    let transport = reader.transport(fixture.vault, vec![server.addr()]);
    tracing::dispatcher::with_default(&dispatch, || {
        assert_eq!(
            transport
                .read_join()
                .expect("join")
                .expect("present")
                .to_cbor()
                .expect("CBOR"),
            fixture.join.to_cbor().expect("CBOR")
        );
        transport.write_join(&fixture.join).expect("no-op write");
        transport
            .replace_join(&fixture.join)
            .expect("no-op replace");
        assert_eq!(transport.devices().expect("devices"), vec![fixture.device]);
        transport
            .push(
                fixture.device,
                &fixture.user.verifying_key(),
                &Cursor::START,
                &fixture.frames,
            )
            .expect("no-op push");
        let read = transport
            .read(fixture.device, &fixture.user.verifying_key(), None)
            .expect("verified log");
        assert_eq!(read.raw, fixture.frames);
        assert_eq!(read.frames.len(), 2);
        assert_eq!(read.cursor, fixture.cursor);
        assert_eq!(
            read.cert.expect("cert").to_cbor().expect("cert bytes"),
            fixture.cert.to_cbor().expect("cert bytes")
        );
        let known = BTreeMap::from([(fixture.device, fixture.cursor)]);
        let pulled = transport
            .pull(
                DeviceId::new_random(),
                &fixture.user.verifying_key(),
                &known,
            )
            .expect("pull");
        assert_eq!(pulled.len(), 1);
        assert_eq!(pulled[0].device, fixture.device);
        let read = pulled
            .into_iter()
            .next()
            .expect("device")
            .read
            .expect("cached cursor");
        assert_eq!(read.cursor, fixture.cursor);
        assert_eq!(read.raw, Vec::<Vec<u8>>::new());
        assert!(
            transport
                .pull(fixture.device, &fixture.user.verifying_key(), &known)
                .expect("skip own log")
                .is_empty()
        );
    });
    assert_eq!(transport.reached(), 1);
    assert_eq!(transport.unreachable(), 0);
    assert_eq!(
        *calls.lock().expect("calls"),
        vec![Call::Heads, Call::Join, Call::Chunk(0), Call::Chunk(1)]
    );
    let text = capture.text();
    assert_events(&text, &successful_operation_events());
    fixture.assert_private(&text, &[&reader, &server]);
    drop(transport);
    shutdown(vec![reader, server]);
}

fn successful_operation_events() -> [(&'static str, &'static str, Option<&'static str>); 18] {
    [
        ("read_join", "started", None),
        ("read_join", "succeeded", None),
        ("write_join", "started", None),
        ("write_join", "succeeded", None),
        ("replace_join", "started", None),
        ("replace_join", "succeeded", None),
        ("devices", "started", None),
        ("devices", "succeeded", None),
        ("push", "started", None),
        ("push", "succeeded", None),
        ("read", "started", None),
        ("read", "succeeded", None),
        ("pull", "started", None),
        ("read", "started", None),
        ("read", "succeeded", None),
        ("pull", "succeeded", None),
        ("pull", "started", None),
        ("pull", "succeeded", None),
    ]
}

#[test]
fn lying_peer_falls_back_and_partial_pull_keeps_device_failure() {
    let _capture_lock = CAPTURE_LOCK.lock().expect("capture lock");
    let capture = Capture::default();
    let dispatch = capture.dispatch();
    let fixture = Fixture::new();
    let reader = reader();
    let honest = node(fixture.source(&reader));
    let mut source = fixture.source(&reader);
    source.head = Cursor {
        seq: 1000,
        hash: [7; 32],
    };
    source.frames.clear();
    let liar = node(source);
    let transport = reader.transport(fixture.vault, vec![liar.addr(), honest.addr()]);
    tracing::dispatcher::with_default(&dispatch, || {
        let read = transport
            .read(fixture.device, &fixture.user.verifying_key(), None)
            .expect("fallback");
        assert_eq!(read.raw, fixture.frames);
        assert_eq!(read.cursor, fixture.cursor);
        assert_eq!(transport.reached(), 2);
        let broken = reader.transport(fixture.vault, vec![liar.addr()]);
        let pulled = broken
            .pull(
                DeviceId::new_random(),
                &fixture.user.verifying_key(),
                &BTreeMap::new(),
            )
            .expect("partial pull result");
        assert_eq!(pulled.len(), 1);
        assert_eq!(pulled[0].device, fixture.device);
        assert_peer_error(
            pulled.into_iter().next().expect("device").read,
            "peer sent no frames",
        );
    });
    let text = capture.text();
    assert_events(
        &text,
        &[
            ("read", "started", None),
            ("read", "succeeded", None),
            ("pull", "started", None),
            ("read", "started", None),
            ("read", "failed", Some("peer")),
            ("pull", "succeeded", None),
        ],
    );
    fixture.assert_private(&text, &[&reader, &liar, &honest]);
    drop(transport);
    shutdown(vec![reader, liar, honest]);
}

#[test]
fn malformed_missing_and_refused_joins_preserve_existing_empty_results() {
    let _capture_lock = CAPTURE_LOCK.lock().expect("capture lock");
    let capture = Capture::default();
    let dispatch = capture.dispatch();
    let fixture = Fixture::new();
    let reader = reader();
    let mut bad = fixture.source(&reader);
    bad.join = Some(b"private-malformed-join".to_vec());
    let malformed = node(bad);
    let mut source = fixture.source(&reader);
    source.join = None;
    let missing = node(source);
    let mut source = fixture.source(&reader);
    source.allow = false;
    let refused = node(source);
    tracing::dispatcher::with_default(&dispatch, || {
        assert!(matches!(
            reader
                .transport(fixture.vault, vec![malformed.addr()])
                .read_join(),
            Err(Error::Proto(_))
        ));
        assert!(
            reader
                .transport(fixture.vault, vec![missing.addr()])
                .read_join()
                .expect("missing join")
                .is_none()
        );
        let denied = reader.transport(fixture.vault, vec![refused.addr()]);
        assert!(denied.read_join().expect("refused join").is_none());
        assert_eq!(
            denied.devices().expect("refused heads"),
            Vec::<DeviceId>::new()
        );
        assert_eq!(denied.unreachable(), 1);
        assert_peer_error(
            denied.read(fixture.device, &fixture.user.verifying_key(), None),
            "no peer reachable",
        );
        assert!(
            denied
                .pull(
                    DeviceId::new_random(),
                    &fixture.user.verifying_key(),
                    &BTreeMap::new()
                )
                .expect("no reached peers")
                .is_empty()
        );
        let empty = reader.transport(fixture.vault, Vec::new());
        assert!(
            empty
                .pull(
                    DeviceId::new_random(),
                    &fixture.user.verifying_key(),
                    &BTreeMap::new()
                )
                .expect("no peers")
                .is_empty()
        );
    });
    let text = capture.text();
    assert_events(
        &text,
        &[
            ("read_join", "started", None),
            ("read_join", "failed", Some("proto")),
            ("read_join", "started", None),
            ("read_join", "succeeded", None),
            ("read_join", "started", None),
            ("read_join", "succeeded", None),
            ("devices", "started", None),
            ("devices", "succeeded", None),
            ("read", "started", None),
            ("read", "failed", Some("peer")),
            ("pull", "started", None),
            ("pull", "succeeded", None),
            ("pull", "started", None),
            ("pull", "succeeded", None),
        ],
    );
    assert!(!text.contains("private-malformed-join"));
    fixture.assert_private(&text, &[&reader, &malformed, &missing, &refused]);
    shutdown(vec![reader, malformed, missing, refused]);
}

fn assert_peer_error<T>(result: rs_pass_sync_client::Result<T>, expected: &str) {
    match result {
        Err(Error::Peer { op, reason }) => {
            assert_eq!(op, "read device log");
            assert!(
                reason.contains(expected),
                "unexpected original peer error: {reason}"
            );
        }
        _ => panic!("expected original peer error"),
    }
}

#[test]
fn signature_and_fork_failures_remain_peer_errors_without_raw_details() {
    let _capture_lock = CAPTURE_LOCK.lock().expect("capture lock");
    let capture = Capture::default();
    let dispatch = capture.dispatch();
    let fixture = Fixture::new();
    let reader = reader();
    let mut bad = fixture.source(&reader);
    *bad.frames[0].last_mut().expect("signature") ^= 1;
    let tampered = node(bad);
    let honest = node(fixture.source(&reader));
    tracing::dispatcher::with_default(&dispatch, || {
        let transport = reader.transport(fixture.vault, vec![tampered.addr()]);
        assert_peer_error(
            transport.read(fixture.device, &fixture.user.verifying_key(), None),
            &rs_pass_sync_proto::Error::Signature.to_string(),
        );
        let transport = reader.transport(fixture.vault, vec![honest.addr()]);
        let fork = Cursor {
            seq: fixture.cursor.seq,
            hash: [9; 32],
        };
        assert_peer_error(
            transport.read(fixture.device, &fixture.user.verifying_key(), Some(&fork)),
            &rs_pass_sync_proto::Error::Fork.to_string(),
        );
        // A peer behind the known cursor still returns no frames, not a rollback failure.
        let ahead = Cursor {
            seq: fixture.cursor.seq + 1,
            hash: [8; 32],
        };
        let read = transport
            .read(fixture.device, &fixture.user.verifying_key(), Some(&ahead))
            .expect("behind peer");
        assert_eq!(read.cursor, ahead);
        assert_eq!(read.raw, Vec::<Vec<u8>>::new());
    });
    let text = capture.text();
    assert_events(
        &text,
        &[
            ("read", "started", None),
            ("read", "failed", Some("peer")),
            ("read", "started", None),
            ("read", "failed", Some("peer")),
            ("read", "started", None),
            ("read", "succeeded", None),
        ],
    );
    fixture.assert_private(&text, &[&reader, &tampered, &honest]);
    shutdown(vec![reader, tampered, honest]);
}
