//! `rs-pass service read` and `rs-pass connect` against an in-process sync server.

#[cfg(unix)]
mod agent;
#[cfg(windows)]
mod agent_windows;
mod connect_tls;
mod secrets;

use std::io::{Read as _, Write as _};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use rs_pass_model::{Item, ItemId, ItemKind, Login, SecretText, Timestamp, VaultId};
use rs_pass_vault::{Reader, Role, ServiceAccount, Vault};
use secrecy::SecretString;
use tempfile::TempDir;

use crate::{PASSWORD, bare};

const CLIENT_ALL: &str = "client-all-vaults-0001";
const CLIENT_A: &str = "client-vault-a-only-02";

/// In-process sync server on a temp SQLite file; returns its URL.
fn spawn_server(database: &Path) -> String {
    let config = rs_pass_server::Config {
        database_url: database.display().to_string(),
        ..rs_pass_server::Config::default()
    };
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .expect("runtime");
        runtime.block_on(async move {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
                .await
                .expect("bind");
            tx.send(listener.local_addr().expect("addr")).expect("send");
            rs_pass_server::serve(listener, config)
                .await
                .expect("serve");
        });
    });
    format!("http://{}", rx.recv().expect("server address"))
}

fn login(vault: VaultId, title: &str, password: &str) -> Item {
    Item {
        id: ItemId::new_random(),
        vault_id: vault,
        title: title.into(),
        tags: Vec::new(),
        favorite: false,
        notes: None,
        custom: Vec::new(),
        created: Timestamp(1),
        modified: Timestamp(1),
        deleted_at: None,
        attachments: rs_pass_model::Attachments::default(),
        kind: ItemKind::Login(Login {
            username: Some("app".into()),
            password: Some(SecretText::from(password.to_owned())),
            ..Login::default()
        }),
    }
}

/// Server-attached owner vault holding one login.
fn owner_vault(dir: &Path, name: &str, server: &str, title: &str, password: &str) -> Vault {
    let (mut vault, _) =
        Vault::create_for_tests(&dir.join(name), &SecretString::from(PASSWORD)).expect("vault");
    vault.sync_attach_server(server, None).expect("attach");
    vault.put(login(vault.id(), title, password)).expect("put");
    vault
}

struct Setup {
    dir: TempDir,
    a: Vault,
    b: Vault,
    token: PathBuf,
}

/// Vaults `a` (item `CI/Deploy`) and `b` (item `Other`), one viewer service account in both.
fn setup() -> Setup {
    let dir = TempDir::new().expect("temp dir");
    let server = spawn_server(&dir.path().join("server.db"));
    let mut a = owner_vault(dir.path(), "a.rspass", &server, "CI/Deploy", "s3cret");
    let mut b = owner_vault(dir.path(), "b.rspass", &server, "Other", "b-pass");
    let token = a.create_service_account("ci", Role::Viewer).expect("sa");
    let account = ServiceAccount::parse(&token).expect("token");
    b.share(account.member_key().expect("key"), Role::Viewer)
        .expect("share");
    let token = account.with_vault(&b).expect("token");
    a.sync_now().expect("sync a");
    b.sync_now().expect("sync b");
    let path = dir.path().join("token");
    std::fs::write(&path, token.as_bytes()).expect("write token");
    Setup {
        dir,
        a,
        b,
        token: path,
    }
}

#[test]
fn service_read_prints_a_field() {
    let s = setup();
    let prefix = &s.a.id().to_string()[..8];
    let reference = format!("rs-pass://{prefix}/CI%2FDeploy/password");
    let out = bare()
        .args(["service", "read", &reference, "--token-file"])
        .arg(&s.token)
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    assert_eq!(String::from_utf8(out).expect("utf-8"), "s3cret\n");

    let token = std::fs::read_to_string(&s.token).expect("token");
    let reference = format!("rs-pass://{}/Other/username", s.b.id());
    bare()
        .args(["service", "read", &reference])
        .env("RS_PASS_SERVICE_TOKEN", token)
        .assert()
        .success()
        .stdout("app\n");
    bare()
        .args(["service", "read", &reference])
        .env_remove("RS_PASS_SERVICE_TOKEN")
        .assert()
        .code(2);
}

/// Reads of `vault` by the service account, as its owner sees them.
fn service_reads(vault: &Vault) -> usize {
    vault
        .audit(Timestamp(0), 500)
        .expect("audit")
        .iter()
        .filter(|r| r.reader == Reader::Service("ci".into()))
        .count()
}

#[test]
fn service_read_many_references() {
    let s = setup();
    let a = &s.a.id().to_string()[..8];
    let b = s.b.id();
    let out = bare()
        .args(["service", "read", "--token-file"])
        .arg(&s.token)
        .arg(format!("rs-pass://{a}/CI%2FDeploy/password"))
        .arg(format!("rs-pass://{a}/CI%2FDeploy/username"))
        .arg(format!("rs-pass://{b}/Other/password"))
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    assert_eq!(
        String::from_utf8(out).expect("utf-8"),
        "s3cret\napp\nb-pass\n"
    );
    assert_eq!(service_reads(&s.a), 1, "one pull of vault a");

    let reference = format!("rs-pass://{a}/CI%2FDeploy/password");
    let out = bare()
        .args(["service", "read", "--json", "--token-file"])
        .arg(&s.token)
        .arg(&reference)
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    let json: serde_json::Value = serde_json::from_slice(&out).expect("json");
    assert_eq!(json, serde_json::json!({ reference.clone(): "s3cret" }));

    // A bad reference fails before any value is printed.
    bare()
        .args(["service", "read", "--token-file"])
        .arg(&s.token)
        .arg(&reference)
        .arg(format!("rs-pass://{a}/Missing/password"))
        .assert()
        .code(1)
        .stdout("");
}

#[cfg(unix)]
#[test]
fn service_exec_env_passes_values_to_the_command() {
    let s = setup();
    let a = &s.a.id().to_string()[..8];
    let token = std::fs::read_to_string(&s.token).expect("token");
    bare()
        .args(["service", "exec-env"])
        .arg(format!("--env=DEPLOY=rs-pass://{a}/CI%2FDeploy/password"))
        .arg(format!("--env=OTHER=rs-pass://{}/Other/username", s.b.id()))
        .env("RS_PASS_SERVICE_TOKEN", token)
        .args(["--", "sh", "-c"])
        .arg(r#"printf '%s %s %s' "$DEPLOY" "$OTHER" "${RS_PASS_SERVICE_TOKEN-unset}""#)
        .assert()
        .success()
        .stdout("s3cret app unset");
    bare()
        .args(["service", "exec-env", "--env", "NOEQUALS", "--token-file"])
        .arg(&s.token)
        .args(["--", "true"])
        .assert()
        .code(2);
}

/// `rs-pass connect` child, killed on drop.
struct Connect {
    child: Child,
    addr: String,
}

impl Drop for Connect {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn free_port() -> u16 {
    TcpListener::bind("127.0.0.1:0")
        .and_then(|l| l.local_addr())
        .expect("free port")
        .port()
}

fn start_connect(s: &Setup) -> Connect {
    let clients = s.dir.path().join("clients");
    let prefix = &s.a.id().to_string()[..8];
    std::fs::write(&clients, format!("{CLIENT_ALL}\n{CLIENT_A} {prefix}\n")).expect("clients");
    let addr = format!("127.0.0.1:{}", free_port());
    let child = Command::new(env!("CARGO_BIN_EXE_rs-pass"))
        .args([
            "connect",
            "--listen",
            &addr,
            "--refresh",
            "1",
            "--token-file",
        ])
        .arg(&s.token)
        .arg("--client-tokens")
        .arg(&clients)
        .env_remove("RS_PASS_SERVICE_TOKEN")
        .stdout(Stdio::null())
        .stderr(std::fs::File::create(s.dir.path().join("connect.log")).expect("log"))
        .spawn()
        .expect("spawn connect");
    let connect = Connect { child, addr };
    let deadline = Instant::now() + Duration::from_secs(30);
    while get(&connect.addr, "/healthz", None).map(|(status, _)| status) != Some(200) {
        assert!(Instant::now() < deadline, "connect never became ready");
        std::thread::sleep(Duration::from_millis(100));
    }
    connect
}

/// Plain HTTP/1.1 GET: status and body, `None` if not reachable.
fn get(addr: &str, path: &str, token: Option<&str>) -> Option<(u16, String)> {
    let mut stream = TcpStream::connect(addr).ok()?;
    let auth = token.map_or_else(String::new, |t| format!("Authorization: Bearer {t}\r\n"));
    let request = format!("GET {path} HTTP/1.1\r\nHost: {addr}\r\n{auth}Connection: close\r\n\r\n");
    stream.write_all(request.as_bytes()).ok()?;
    let mut response = String::new();
    stream.read_to_string(&mut response).ok()?;
    let status = response.split(' ').nth(1)?.parse().ok()?;
    let (_, body) = response.split_once("\r\n\r\n")?;
    Some((status, body.to_owned()))
}

#[test]
fn connect_serves_values_to_client_tokens() {
    let s = setup();
    let connect = start_connect(&s);
    let a = s.a.id().to_string();
    let b = s.b.id().to_string();
    let call = |path: &str, token| get(&connect.addr, path, token).expect("response");

    let field = format!("/v1/secrets/{}/CI%2FDeploy/password", &a[..8]);
    assert_eq!(
        call(&field, Some(CLIENT_ALL)),
        (200, r#"{"value":"s3cret"}"#.to_owned())
    );
    assert_eq!(call(&field, Some(CLIENT_A)).0, 200);
    let (status, body) = call(&format!("/v1/secrets/{b}/Other"), Some(CLIENT_ALL));
    assert_eq!(status, 200);
    assert!(body.contains(r#""password":"b-pass""#), "{body}");
    assert!(body.contains(r#""username":"app""#), "{body}");

    assert_eq!(
        call(&field, None),
        (401, r#"{"error":"unauthorized"}"#.to_owned())
    );
    assert_eq!(call(&field, Some("wrong-token-000000000")).0, 401);
    assert_eq!(
        call(&format!("/v1/secrets/{b}/Other/password"), Some(CLIENT_A)),
        (403, r#"{"error":"forbidden"}"#.to_owned())
    );
    assert_eq!(
        call(
            &format!("/v1/secrets/{a}/Missing/password"),
            Some(CLIENT_ALL)
        ),
        (404, r#"{"error":"not_found"}"#.to_owned())
    );
    assert_eq!(
        call(
            &format!("/v1/secrets/{a}/CI%2FDeploy/nope"),
            Some(CLIENT_ALL)
        )
        .0,
        404
    );
    assert_eq!(call("/healthz", None).0, 200);

    let log = std::fs::read_to_string(s.dir.path().join("connect.log")).expect("log");
    assert!(
        log.contains("GET /v1/secrets/{vault}/{item}/{field} 200"),
        "{log}"
    );
    for secret in ["s3cret", "b-pass", CLIENT_ALL, CLIENT_A] {
        assert!(!log.contains(secret), "log leaks {secret}");
    }
}

#[test]
fn connect_stops_serving_a_vault_after_membership_is_removed() {
    let mut s = setup();
    let connect = start_connect(&s);
    let field = format!("/v1/secrets/{}/CI%2FDeploy/password", s.a.id());
    let other = format!("/v1/secrets/{}/Other/password", s.b.id());
    let user = ServiceAccount::parse(&std::fs::read_to_string(&s.token).expect("token"))
        .expect("service account")
        .member_key()
        .expect("key");
    assert_eq!(
        get(&connect.addr, &field, Some(CLIENT_ALL))
            .expect("read")
            .0,
        200
    );
    s.a.remove_member(user.user_id).expect("remove");
    s.a.sync_now().expect("publish removal");
    let deadline = Instant::now() + Duration::from_secs(15);
    while get(&connect.addr, "/healthz", None).expect("health").0 == 200 {
        assert!(
            Instant::now() < deadline,
            "cache stayed ready after revocation"
        );
        std::thread::sleep(Duration::from_millis(50));
    }
    assert_eq!(
        get(&connect.addr, &field, Some(CLIENT_ALL)).expect("read"),
        (503, r#"{"error":"unavailable"}"#.into())
    );
    assert_eq!(
        get(&connect.addr, &other, Some(CLIENT_ALL))
            .expect("other vault")
            .0,
        200
    );
    s.a.share(user, Role::Viewer).expect("readmit");
    s.a.sync_now().expect("publish readmission");
    let deadline = Instant::now() + Duration::from_secs(15);
    while get(&connect.addr, "/healthz", None).expect("health").0 == 503 {
        assert!(
            Instant::now() < deadline,
            "cache did not recover after readmission"
        );
        std::thread::sleep(Duration::from_millis(50));
    }
    assert_eq!(
        get(&connect.addr, &field, Some(CLIENT_ALL))
            .expect("read")
            .0,
        200
    );
}

#[test]
fn connect_refuses_to_start_without_client_tokens() {
    let s = setup();
    let clients = s.dir.path().join("clients");
    std::fs::write(&clients, "# none\n").expect("clients");
    bare()
        .args(["connect", "--token-file"])
        .arg(&s.token)
        .arg("--client-tokens")
        .arg(&clients)
        .assert()
        .failure();
}

#[test]
fn machine_commands_refuse_vault_flags() {
    let message = "do not apply to `service`, `connect`, `agent` and `mcp`";
    bare()
        .args(["--vault", "x", "service", "read", "rs-pass://a/b/c"])
        .args(["--token-file", "t"])
        .assert()
        .code(2)
        .stderr(predicates::str::contains(message));
    bare()
        .args(["connect", "--client-tokens", "c", "--password-stdin"])
        .assert()
        .code(2)
        .stderr(predicates::str::contains(message));
    let data = tempfile::tempdir().expect("tempdir");
    bare()
        .env("RS_PASS_DATA_DIR", data.path())
        .args(["--no-keystore", "mcp"])
        .assert()
        .code(2)
        .stderr(predicates::str::contains(message));
    // From the environment it is no typed option: the missing token file fails instead.
    bare()
        .env("RS_PASS_VAULT", "x")
        .args(["service", "read", "rs-pass://a/b/c"])
        .args(["--token-file", "/nonexistent/t"])
        .assert()
        .code(1)
        .stderr(predicates::str::contains("cannot read /nonexistent/t"));
}
