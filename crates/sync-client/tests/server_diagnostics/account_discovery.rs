use std::net::TcpListener;

use base64ct::{Base64UrlUnpadded, Encoding as _};
use rs_pass_sync_client::{AccountLookup, Error, ServerTransport};
use rs_pass_sync_proto::membership::MemberKey;
use rs_pass_sync_proto::server::account_discovery::{
    Capability, LookupRequest, LookupResponse, ROUTE, VERSION,
};
use rs_pass_sync_proto::server::decode;

use super::support::{
    Capture, Fixture, Reply, Request, Server, TOKEN, assert_events, lock_capture, login_replies,
};

const EMAIL: &str = "MiXeD+Tag@example.test";
const MALFORMED: &str = "private directory response";

#[test]
fn directory_misses_and_refusals_report_only_fixed_outcomes() {
    let _lock = lock_capture();
    let fx = Fixture::new();
    let mut replies = vec![Reply::new("GET", ROUTE, 404, Vec::new())];
    replies.extend(compatible());
    replies.push(Reply::new(
        "POST",
        ROUTE,
        200,
        MALFORMED.as_bytes().to_vec(),
    ));
    let server = Server::new(fx.vault, replies);
    let capture = Capture::default();
    tracing::dispatcher::with_default(&capture.dispatch(), || {
        assert!(!ServerTransport::supports_account_discovery(&server.url, fx.vault).unwrap());
        let error = ServerTransport::lookup_account(&server.url, fx.vault, &fx.login(), EMAIL)
            .expect_err("malformed directory reply");
        assert!(matches!(
            error,
            Error::Proto(rs_pass_sync_proto::Error::Format { .. })
        ));
    });
    let events = capture.text();
    let directory_events = events
        .lines()
        .filter(|line| line.contains("operation=\"directory_"))
        .collect::<Vec<_>>()
        .join("\n");
    assert_events(
        &directory_events,
        &[
            ("directory_capability", None),
            ("directory_lookup", Some("proto")),
        ],
    );
    fx.assert_private(&events, &server.url);
    assert!(!events.contains(EMAIL));
    assert!(!events.contains(MALFORMED));
    assert_eq!(server.finish().len(), 5);
}

fn compatible() -> Vec<Reply> {
    let mut replies = vec![Reply::cbor("GET", ROUTE, &Capability { version: VERSION })];
    replies.extend(login_replies());
    replies
}

#[test]
fn configured_directory_receives_the_exact_email_only_after_authenticated_session() {
    let _lock = lock_capture();
    let fx = Fixture::new();
    let key = MemberKey {
        user_id: fx.join.user_id,
        public: fx.join.user_public.clone(),
    };
    let mut replies = compatible();
    replies.push(Reply::cbor(
        "POST",
        ROUTE,
        &LookupResponse {
            member_key: key.to_text(),
        },
    ));
    let directory = Server::new(fx.vault, replies);
    let found = ServerTransport::lookup_account(&directory.url, fx.vault, &fx.login(), EMAIL)
        .expect("lookup");
    assert!(matches!(found, AccountLookup::Found(found) if *found == key));

    let requests = directory.finish();
    let [probe, challenge, session, lookup] = requests.as_slice() else {
        panic!("expected probe, login and one lookup");
    };
    for unauthenticated in [probe, challenge, session] {
        assert!(!unauthenticated.headers.contains("authorization:"));
        assert!(!unauthenticated.headers.contains(EMAIL));
        assert!(
            !unauthenticated
                .body
                .windows(EMAIL.len())
                .any(|s| s == EMAIL.as_bytes())
        );
    }
    assert_eq!(probe.body.len(), 0);
    fx.assert_session(session);
    assert!(lookup.headers.contains(&format!(
        "authorization: Bearer {}\r\n",
        Base64UrlUnpadded::encode_string(&TOKEN),
    )));
    assert!(!lookup.headers.contains(EMAIL));
    let body: LookupRequest<'_> = decode(&lookup.body).expect("lookup CBOR");
    assert_eq!(body.email, EMAIL);
    assert!(!format!("{body:?}").contains(EMAIL));
}

#[test]
fn device_only_directory_and_unknown_version_receive_no_email_or_login() {
    let _lock = lock_capture();
    let fx = Fixture::new();
    for reply in [
        Reply::new("GET", ROUTE, 404, Vec::new()),
        Reply::cbor(
            "GET",
            ROUTE,
            &Capability {
                version: VERSION + 1,
            },
        ),
    ] {
        let server = Server::new(fx.vault, vec![reply]);
        assert!(matches!(
            ServerTransport::lookup_account(&server.url, fx.vault, &fx.login(), EMAIL),
            Ok(AccountLookup::Unsupported)
        ));
        let [Request { headers, body }] = server.finish().try_into().expect("one probe");
        assert!(!headers.contains(EMAIL) && !headers.contains("authorization:"));
        assert_eq!(body.len(), 0);
    }
}

#[test]
fn directory_redirect_never_reaches_another_origin() {
    let _lock = lock_capture();
    let fx = Fixture::new();
    let untrusted = TcpListener::bind("127.0.0.1:0").expect("bind untrusted origin");
    untrusted
        .set_nonblocking(true)
        .expect("nonblocking listener");
    let destination = format!(
        "http://{}/collect",
        untrusted.local_addr().expect("address")
    );
    let mut replies = compatible();
    replies.push(Reply::redirect("POST", ROUTE, destination));
    let directory = Server::new(fx.vault, replies);
    let error = ServerTransport::lookup_account(&directory.url, fx.vault, &fx.login(), EMAIL)
        .expect_err("redirect rejected");
    assert!(matches!(error, Error::Server { status: 307, .. }));
    directory.finish();
    let failure = untrusted.accept().expect_err("no cross-origin connection");
    assert_eq!(failure.kind(), std::io::ErrorKind::WouldBlock);
}
