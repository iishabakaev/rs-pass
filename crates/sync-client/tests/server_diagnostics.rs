//! Public server operations over real HTTP keep authentication and protocol data private.

#[path = "server_diagnostics/account_discovery.rs"]
mod account_discovery;
#[path = "server_diagnostics/support.rs"]
mod support;

use std::net::TcpListener;

use base64ct::{Base64UrlUnpadded, Encoding as _};
use rs_pass_sync_client::{Error, ServerTransport, Transport};
use rs_pass_sync_proto::server::{
    self as wire, AuditEntry, AuditPage, DeviceHead, Heads, PushRequest, PushResponse, VaultUsage,
};
use rs_pass_sync_proto::{Cursor, JoinInfo};
use secrecy::SecretString;
use support::{
    Capture, Fixture, PRIVATE, Reply, Server, TOKEN, assert_events, lock_capture, login_replies,
};

fn audit_page(fx: &Fixture) -> AuditPage {
    AuditPage {
        entries: vec![AuditEntry {
            at_ms: 76543,
            device_id: fx.device,
            user_id: Some([3; 16]),
            ip: "192.0.2.143".to_owned(),
            log_device: fx.device,
            after: 0,
            until: 2,
            items: Vec::new(),
        }],
    }
}

fn success_replies(fx: &Fixture, usage: &VaultUsage) -> Vec<Reply> {
    let mut replies = login_replies();
    replies.extend([
        Reply::new("GET", "join", 404, PRIVATE.as_bytes().to_vec()),
        Reply::new("PUT", "join", 204, Vec::new()),
        Reply::new("GET", "join", 200, fx.join.to_cbor().expect("join bytes")),
        Reply::new("PUT", "join", 204, Vec::new()),
        Reply::cbor("GET", "usage", usage),
    ]);
    for status in [404, 405, 501] {
        replies.push(Reply::new(
            "GET",
            "usage",
            status,
            PRIVATE.as_bytes().to_vec(),
        ));
    }
    replies.extend([
        Reply::cbor("GET", "audit?after=76542&limit=1", &audit_page(fx)),
        Reply::cbor(
            "GET",
            "heads",
            &Heads {
                devices: vec![DeviceHead {
                    device_id: fx.device,
                    head: fx.cursor.into(),
                }],
                vault_seq: 2,
            },
        ),
        Reply::cbor(
            "POST",
            format!("devices/{}/log", fx.device),
            &PushResponse {
                head: fx.cursor.into(),
            },
        ),
        Reply::cbor(
            "GET",
            format!("devices/{}/log?after=0", fx.device),
            &fx.chunk(fx.frames[0].clone(), Vec::new()),
        ),
        Reply::cbor(
            "GET",
            format!("devices/{}/log?after=1", fx.device),
            &fx.chunk(fx.frames[1].clone(), fx.frames[0].clone()),
        ),
        Reply::cbor(
            "GET",
            format!("devices/{}/log?after=2", fx.device),
            &fx.chunk(Vec::new(), fx.frames[0].clone()),
        ),
        Reply::new("DELETE", "", 204, Vec::new()),
    ]);
    replies
}

#[test]
fn server_success_and_optional_reads_keep_wire_data_and_logs_private() {
    let _capture_guard = lock_capture();
    let fx = Fixture::new();
    let usage = VaultUsage {
        stored_bytes: u64::MAX,
        quota_bytes: 0,
        device_count: 7,
        device_limit: 9,
    };
    let server = Server::new(fx.vault, success_replies(&fx, &usage));
    let capture = Capture::default();
    tracing::dispatcher::with_default(&capture.dispatch(), || {
        let t = ServerTransport::open(&server.url, fx.vault)
            .expect("open")
            .with_registration(Some(SecretString::from(PRIVATE)))
            .log_in(&fx.login())
            .expect("login");
        assert!(t.read_join().expect("missing join").is_none());
        t.write_join(&fx.join).expect("publish join");
        assert_eq!(
            t.read_join()
                .expect("read join")
                .expect("join")
                .to_cbor()
                .expect("join bytes"),
            fx.join.to_cbor().expect("original join bytes")
        );
        let mut replacement = fx.join.clone();
        replacement.epoch = 2;
        t.replace_join(&replacement).expect("replace join");
        assert_eq!(t.usage().expect("usage"), Some(usage));
        for _ in 0..3 {
            assert_eq!(t.usage().expect("unsupported usage"), None);
        }
        assert_eq!(t.audit(76542, 1).expect("audit"), audit_page(&fx));
        assert_eq!(t.devices().expect("devices"), vec![fx.device]);
        t.push(
            fx.device,
            &fx.user.verifying_key(),
            &Cursor::START,
            &fx.frames,
        )
        .expect("push");
        let read =
            Transport::read(&t, fx.device, &fx.user.verifying_key(), None).expect("read log");
        assert_eq!(read.raw, fx.frames);
        assert_eq!(read.cursor, fx.cursor);
        assert!(!read.incomplete_tail);
        assert_eq!(
            read.cert.expect("certificate").name.as_deref(),
            Some(PRIVATE)
        );
        t.delete_vault().expect("delete server copy");
    });
    let text = capture.text();
    assert_events(
        &text,
        &[
            ("open", None),
            ("log_in", None),
            ("read_join", None),
            ("write_join", None),
            ("read_join", None),
            ("replace_join", None),
            ("usage", None),
            ("usage", None),
            ("usage", None),
            ("usage", None),
            ("audit", None),
            ("devices", None),
            ("push", None),
            ("read", None),
            ("delete_vault", None),
        ],
    );
    fx.assert_private(&text, &server.url);
    assert!(!text.contains("192.0.2.143"));
    let requests = server.finish();
    fx.assert_session(&requests[1]);
    assert_eq!(requests[3].body, fx.join.to_cbor().expect("join bytes"));
    assert_eq!(
        JoinInfo::from_cbor(&requests[5].body)
            .expect("replacement")
            .epoch,
        2
    );
    assert!(
        requests[3]
            .headers
            .contains(&format!("{}: {PRIVATE}", wire::REGISTRATION_HEADER))
    );
    for request in &requests[6..] {
        assert!(request.headers.contains(&format!(
            "authorization: Bearer {}",
            Base64UrlUnpadded::encode_string(&TOKEN)
        )));
    }
    let pushed: PushRequest = wire::decode(&requests[12].body).expect("push body");
    assert_eq!(pushed.expected, Cursor::START.into());
    assert_eq!(pushed.frames, fx.frames.concat());
}

fn refusal_replies(fx: &Fixture) -> Vec<Reply> {
    let mut replies = login_replies();
    replies.extend([
        Reply::error("PUT", "join", 409, wire::ErrorCode::JoinConflict, None),
        Reply::error("PUT", "join", 403, wire::ErrorCode::Forbidden, None),
        Reply::new("GET", "heads", 401, PRIVATE.as_bytes().to_vec()),
        Reply::error(
            "POST",
            format!("devices/{}/log", fx.device),
            409,
            wire::ErrorCode::Diverged,
            Some(fx.cursor),
        ),
        Reply::new("GET", "join", 200, PRIVATE.as_bytes().to_vec()),
        Reply::new("GET", "usage", 500, PRIVATE.as_bytes().to_vec()),
        Reply::error(
            "GET",
            "audit?after=0&limit=1",
            403,
            wire::ErrorCode::Revoked,
            None,
        ),
        Reply::new(
            "GET",
            format!("devices/{}/log?after=0", fx.device),
            200,
            PRIVATE.as_bytes().to_vec(),
        ),
        Reply::error("DELETE", "", 403, wire::ErrorCode::Forbidden, None),
        Reply::error("POST", "challenge", 403, wire::ErrorCode::Revoked, None),
    ]);
    replies
}

#[test]
fn server_refusals_and_malformed_responses_preserve_errors_without_payloads() {
    let _capture_guard = lock_capture();
    let fx = Fixture::new();
    let server = Server::new(fx.vault, refusal_replies(&fx));
    let t = fx.transport(&server);
    let unauthenticated = ServerTransport::open(&server.url, fx.vault).expect("open");
    let capture = Capture::default();
    tracing::dispatcher::with_default(&capture.dispatch(), || {
        assert!(matches!(t.write_join(&fx.join), Err(Error::JoinExists)));
        assert!(matches!(
            t.replace_join(&fx.join),
            Err(Error::Server {
                status: 403,
                code: Some(wire::ErrorCode::Forbidden),
                ..
            })
        ));
        assert!(matches!(t.devices(), Err(Error::Unauthorized)));
        assert!(matches!(
            t.push(
                fx.device,
                &fx.user.verifying_key(),
                &Cursor::START,
                &fx.frames
            ),
            Err(Error::Diverged {
                on_disk: 2,
                expected: 0
            })
        ));
        assert!(matches!(t.read_join(), Err(Error::Proto(_))));
        assert!(matches!(
            t.usage(),
            Err(Error::Server {
                status: 500,
                code: None,
                ..
            })
        ));
        assert!(matches!(t.audit(0, 1), Err(Error::Revoked)));
        assert!(matches!(
            t.read(fx.device, &fx.user.verifying_key(), None),
            Err(Error::Proto(_))
        ));
        assert!(matches!(
            t.delete_vault(),
            Err(Error::Server { status: 403, .. })
        ));
        assert!(matches!(
            unauthenticated.log_in(&fx.login()),
            Err(Error::Revoked)
        ));
    });
    let text = capture.text();
    assert_events(
        &text,
        &[
            ("write_join", Some("join_exists")),
            ("replace_join", Some("server")),
            ("devices", Some("unauthorized")),
            ("push", Some("diverged")),
            ("read_join", Some("proto")),
            ("usage", Some("server")),
            ("audit", Some("revoked")),
            ("read", Some("proto")),
            ("delete_vault", Some("server")),
            ("log_in", Some("revoked")),
        ],
    );
    fx.assert_private(&text, &server.url);
    assert!(!text.contains("invalid CBOR"));
    server.finish();
}

#[test]
fn server_log_signature_rollback_fork_and_invalid_progress_stay_rejected() {
    let _capture_guard = lock_capture();
    let fx = Fixture::new();
    let path = |seq| format!("devices/{}/log?after={seq}", fx.device);
    let mut tampered = fx.frames.concat();
    *tampered.last_mut().expect("signature byte") ^= 1;
    let mut fork = fx.cursor;
    fork.hash[0] ^= 1;
    let mut rollback = fx.cursor;
    rollback.seq = 1;
    let mut replies = login_replies();
    replies.extend([
        Reply::cbor("GET", path(0), &fx.chunk(tampered, Vec::new())),
        Reply::cbor(
            "GET",
            path(2),
            &wire::LogChunk {
                head: rollback.into(),
                first: Vec::new(),
                frames: Vec::new(),
                base: None,
            },
        ),
        Reply::cbor(
            "GET",
            path(2),
            &wire::LogChunk {
                head: fork.into(),
                first: Vec::new(),
                frames: Vec::new(),
                base: None,
            },
        ),
        Reply::cbor("GET", path(0), &fx.chunk(Vec::new(), Vec::new())),
    ]);
    let server = Server::new(fx.vault, replies);
    let t = fx.transport(&server);
    let capture = Capture::default();
    tracing::dispatcher::with_default(&capture.dispatch(), || {
        assert!(matches!(
            t.read(fx.device, &fx.user.verifying_key(), None),
            Err(Error::Proto(rs_pass_sync_proto::Error::Signature))
        ));
        assert!(matches!(
            t.read(fx.device, &fx.user.verifying_key(), Some(&fx.cursor)),
            Err(Error::Proto(rs_pass_sync_proto::Error::Rollback))
        ));
        assert!(matches!(
            t.read(fx.device, &fx.user.verifying_key(), Some(&fx.cursor)),
            Err(Error::Proto(rs_pass_sync_proto::Error::Fork))
        ));
        assert!(matches!(
            t.read(fx.device, &fx.user.verifying_key(), None),
            Err(Error::Server {
                status: 200,
                code: None,
                ..
            })
        ));
    });
    let text = capture.text();
    assert_events(
        &text,
        &[
            ("read", Some("proto")),
            ("read", Some("proto")),
            ("read", Some("proto")),
            ("read", Some("server")),
        ],
    );
    fx.assert_private(&text, &server.url);
    assert!(!text.contains("signature or certificate check failed"));
    server.finish();
}

#[test]
fn server_invalid_url_network_and_missing_session_emit_fixed_causes() {
    let _capture_guard = lock_capture();
    let fx = Fixture::new();
    let listener = TcpListener::bind("127.0.0.1:0").expect("reserved address");
    let url = format!("http://{}", listener.local_addr().expect("address"));
    drop(listener);
    let t = ServerTransport::open(&url, fx.vault).expect("open");
    let capture = Capture::default();
    tracing::dispatcher::with_default(&capture.dispatch(), || {
        assert!(matches!(
            ServerTransport::open(
                &format!("https://example.invalid/{PRIVATE}?token={PRIVATE}"),
                fx.vault
            ),
            Err(Error::ServerUrl)
        ));
        assert!(matches!(t.read_join(), Err(Error::Http { .. })));
        assert!(matches!(t.usage(), Err(Error::Unauthorized)));
        assert!(matches!(t.audit(0, 1), Err(Error::Unauthorized)));
        assert!(matches!(t.devices(), Err(Error::Unauthorized)));
        assert!(matches!(t.delete_vault(), Err(Error::Unauthorized)));
        assert!(matches!(
            t.push(
                fx.device,
                &fx.user.verifying_key(),
                &Cursor::START,
                &fx.frames
            ),
            Err(Error::Unauthorized)
        ));
        assert!(matches!(
            t.read(fx.device, &fx.user.verifying_key(), None),
            Err(Error::Unauthorized)
        ));
        assert!(matches!(t.log_in(&fx.login()), Err(Error::Http { .. })));
    });
    let text = capture.text();
    assert_events(
        &text,
        &[
            ("open", Some("server_url")),
            ("read_join", Some("http")),
            ("usage", Some("unauthorized")),
            ("audit", Some("unauthorized")),
            ("devices", Some("unauthorized")),
            ("delete_vault", Some("unauthorized")),
            ("push", Some("unauthorized")),
            ("read", Some("unauthorized")),
            ("log_in", Some("http")),
        ],
    );
    fx.assert_private(&text, &url);
    assert!(!text.contains("error sending request"));
}
