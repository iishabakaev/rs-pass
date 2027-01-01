//! Server usage stays optional and independent from local status and sync.

use std::sync::{Arc, Mutex};

use axum::body::to_bytes;
use axum::extract::Request;
use axum::http::StatusCode;
use rs_pass_crypto::SecretKey;
use rs_pass_sync_proto::server::{self as wire, PushRequest, PushResponse};
use rs_pass_sync_proto::{frame_cursor, split_frames};
use secrecy::SecretString;

use crate::{PASSWORD, Vault};

/// Old server fixture: an empty-vault sync works, but usage returns the selected HTTP response.
struct UsageServer {
    url: String,
    requests: Arc<Mutex<Vec<String>>>,
    stop: Option<tokio::sync::oneshot::Sender<()>>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl UsageServer {
    fn start(status: StatusCode) -> Self {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .expect("runtime");
        let listener = runtime
            .block_on(tokio::net::TcpListener::bind("127.0.0.1:0"))
            .expect("listener");
        let url = format!("http://{}", listener.local_addr().expect("address"));
        let requests = Arc::new(Mutex::new(Vec::new()));
        let seen = Arc::clone(&requests);
        let app = axum::Router::new().fallback(move |request: Request| {
            let seen = Arc::clone(&seen);
            async move {
                let endpoint = request.uri().path().rsplit('/').next().unwrap_or("");
                seen.lock()
                    .expect("requests")
                    .push(format!("{} {endpoint}", request.method()));
                match (request.method().as_str(), endpoint) {
                    ("GET", "join") => (StatusCode::NOT_FOUND, Vec::new()),
                    ("PUT", "join") => (StatusCode::CREATED, Vec::new()),
                    ("POST", "challenge" | "session") => {
                        // Both messages use {0: bytes(32), 1: expires_ms}.
                        let mut body = vec![0xa2, 0x00, 0x58, 0x20];
                        body.extend([7; 32]);
                        body.extend([0x01, 0x00]);
                        (StatusCode::OK, body)
                    }
                    ("POST", "log") => (StatusCode::OK, append_response(request).await),
                    ("GET", "heads") => (StatusCode::OK, vec![0xa2, 0x00, 0x80, 0x01, 0x00]),
                    ("GET", "usage") if request.headers().contains_key("authorization") => {
                        (status, b"private response body".to_vec())
                    }
                    _ => (StatusCode::INTERNAL_SERVER_ERROR, Vec::new()),
                }
            }
        });
        let (stop, stopped) = tokio::sync::oneshot::channel();
        let thread = std::thread::spawn(move || {
            runtime.block_on(async move {
                axum::serve(listener, app)
                    .with_graceful_shutdown(async {
                        let _ = stopped.await;
                    })
                    .await
                    .expect("server");
            });
        });
        Self {
            url,
            requests,
            stop: Some(stop),
            thread: Some(thread),
        }
    }

    fn attach(&self, vault: &Vault) {
        let mut opened = rs_pass_vault::Vault::unlock(
            &vault.path,
            &SecretString::from(PASSWORD),
            &SecretKey::parse(&vault.secret_key).expect("Secret Key"),
        )
        .expect("unlock");
        opened.sync_attach_server(&self.url, None).expect("attach");
        self.requests.lock().expect("requests").clear();
    }
}

async fn append_response(request: Request) -> Vec<u8> {
    let body = to_bytes(request.into_body(), 1024 * 1024)
        .await
        .expect("append body");
    let append: PushRequest = wire::decode(&body).expect("append request");
    let frames = split_frames(&append.frames).expect("append frames");
    let head = frames.last().map_or(append.expected, |last| {
        let count = u64::try_from(frames.len()).expect("frame count");
        let seq = append
            .expected
            .seq
            .checked_add(count)
            .expect("head sequence");
        frame_cursor(last, seq).expect("head cursor").into()
    });
    wire::encode(&PushResponse { head }).expect("append response")
}

impl Drop for UsageServer {
    fn drop(&mut self) {
        drop(self.stop.take());
        self.thread.take().expect("thread").join().expect("server");
    }
}

#[test]
fn server_address_is_revealed_only_on_request() {
    const MARKER: &str = "private-cli-test-route";
    let server = UsageServer::start(StatusCode::FORBIDDEN);
    let route = format!("{}/sync/{MARKER}", server.url);
    let vault = Vault::init();
    let log = vault.dir.path().join("rs-pass-cli.log");
    for args in [
        &["sync", "attach", "--server", &route][..],
        &["sync", "status"],
        &["sync", "status", "--json"],
        &["sync", "status", "--all", "--json"],
        &["sync", "usage"],
        &["debug", "report"],
    ] {
        let out = vault
            .cmd(&["--log-file", log.to_str().unwrap()], &[])
            .args(args)
            .env("RS_PASS_LOG", "debug")
            .env("RS_PASS_DATA_DIR", vault.dir.path())
            .output()
            .unwrap();
        assert_eq!(out.status.success(), args[1] != "usage");
        for bytes in [&out.stdout, &out.stderr] {
            assert!(!String::from_utf8_lossy(bytes).contains(MARKER));
        }
    }
    let logs = std::fs::read_to_string(log).unwrap();
    assert!(!logs.is_empty() && !logs.contains(MARKER));
    assert_eq!(vault.out(&["sync", "server-url"], &[]).trim(), route);
}

#[test]
fn usage_reports_server_values_without_pushing_pending_changes() {
    let vault = Vault::init();
    let server = super::spawn_server_with(rs_pass_server::Config {
        database_url: vault.dir.path().join("server.db").display().to_string(),
        vault_quota_bytes: 1_000_000,
        max_devices_per_vault: 5,
        ..rs_pass_server::Config::default()
    });
    vault.out(&["sync", "attach", "--server", &server], &[]);
    let before: serde_json::Value =
        serde_json::from_str(&vault.out(&["sync", "usage", "--json"], &[])).expect("usage");
    assert!(before["stored_bytes"].as_u64().expect("bytes") > 0);
    assert_eq!(before["quota_bytes"], 1_000_000);
    assert_eq!(before["device_count"], 1);
    assert_eq!(before["device_limit"], 5);
    vault.out(&["add", "login", "--title", "pending"], &["pw"]);
    let after: serde_json::Value =
        serde_json::from_str(&vault.out(&["sync", "usage", "--json"], &[])).expect("usage");
    assert_eq!(before, after, "usage must not push the pending record");
    assert_eq!(
        vault.out(&["sync", "usage"], &[]),
        format!(
            "stored_bytes {}\nquota_bytes 1000000\ndevice_count 1\ndevice_limit 5\n",
            before["stored_bytes"]
        )
    );
    assert!(vault.out(&["sync"], &[]).starts_with("pushed 1 pulled 0"));
}

#[test]
fn usage_handles_old_endpoints_while_status_stays_local() {
    for status in [
        StatusCode::NOT_FOUND,
        StatusCode::METHOD_NOT_ALLOWED,
        StatusCode::NOT_IMPLEMENTED,
    ] {
        let vault = Vault::init();
        let server = UsageServer::start(status);
        server.attach(&vault);
        vault.out(&["sync", "status", "--json"], &[]);
        assert!(server.requests.lock().expect("requests").is_empty());
        assert_eq!(vault.out(&["sync", "usage", "--json"], &[]).trim(), "null");
        assert_eq!(
            vault.out(&["sync", "usage"], &[]),
            "server usage unavailable\n"
        );
        assert_eq!(
            *server.requests.lock().expect("requests"),
            ["POST challenge", "POST session", "GET usage"].repeat(2)
        );
        server.requests.lock().expect("requests").clear();
        assert!(vault.out(&["sync"], &[]).starts_with("pushed 0 pulled 0"));
        let requests = server.requests.lock().expect("requests");
        assert!(requests.iter().any(|request| request == "GET heads"));
        assert!(requests.iter().all(|request| request != "GET usage"));
    }
}

#[test]
fn usage_keeps_operational_and_decode_failures_as_errors() {
    for status in [
        StatusCode::UNAUTHORIZED,
        StatusCode::FORBIDDEN,
        StatusCode::TOO_MANY_REQUESTS,
        StatusCode::INTERNAL_SERVER_ERROR,
        StatusCode::OK,
    ] {
        let vault = Vault::init();
        let server = UsageServer::start(status);
        server.attach(&vault);
        let output = vault
            .cmd(&["sync", "usage", "--json"], &[])
            .assert()
            .code(1)
            .get_output()
            .clone();
        assert_eq!(output.stdout.as_slice(), b"");
        let error = String::from_utf8(output.stderr).expect("stderr");
        assert!(!error.contains(&server.url), "server address leaked");
        assert!(
            !error.contains("private response body"),
            "response body leaked"
        );
    }
    let vault = Vault::init();
    let server = UsageServer::start(StatusCode::NOT_FOUND);
    server.attach(&vault);
    drop(server);
    vault.out(&["sync", "status", "--json"], &[]);
    vault.cmd(&["sync", "usage"], &[]).assert().code(1);
}

#[test]
fn usage_requires_a_server_and_refuses_all() {
    let vault = Vault::init();
    vault.cmd(&["sync", "usage"], &[]).assert().code(1);
    let folder = vault.dir.path().join("shared");
    vault.out(&["sync", "attach", folder.to_str().expect("path")], &[]);
    vault
        .cmd(&["sync", "usage", "--json"], &[])
        .assert()
        .code(1);
    vault.cmd(&["sync", "--all", "usage"], &[]).assert().code(2);
}
