//! Foreground file delivery: fresh relay reads, atomic private snapshots and fail-closed cleanup.

mod environment;
mod files;
mod templates;

use std::io::{BufRead as _, BufReader, Read as _};
use std::os::unix::ffi::OsStringExt as _;
use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _, symlink};
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{Receiver, RecvTimeoutError, channel};
use std::time::Duration;

use rs_pass_model::{ItemKind, SecretText, Timestamp};
use rs_pass_vault::{Reader, Role, Scope, Vault};
use serde_json::{Value, json};

use super::{Setup, login, owner_vault, service_reads, setup, spawn_server};
use crate::bare;

const WAIT: Duration = Duration::from_secs(20);

struct Agent {
    child: Child,
    events: Receiver<String>,
    stderr: String,
}

impl Agent {
    fn start(setup: &Setup, output: &Path, fields: &[String], refresh: u64) -> Self {
        let mut command = Command::new(env!("CARGO_BIN_EXE_rs-pass"));
        command
            .args(["agent", "--token-file"])
            .arg(&setup.token)
            .arg("--output-dir")
            .arg(output)
            .arg("--refresh")
            .arg(refresh.to_string())
            .env_remove("RS_PASS_SERVICE_TOKEN")
            .env_remove("RS_PASS_LOG")
            .env("RS_PASS_DATA_DIR", setup.dir.path().join("no-local-vault"))
            .env("RS_PASS_VAULT", "ignored-environment-vault")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        for field in fields {
            command.arg("--field").arg(field);
        }
        let mut child = command.spawn().expect("agent child");
        let stderr = child.stderr.take().expect("stderr pipe");
        let (send, events) = channel();
        std::thread::spawn(move || {
            for line in BufReader::new(stderr).lines() {
                if send.send(line.expect("stderr line")).is_err() {
                    break;
                }
            }
        });
        Self {
            child,
            events,
            stderr: String::new(),
        }
    }

    fn event(&mut self, expected: &str) {
        loop {
            let line = self.events.recv_timeout(WAIT).unwrap_or_else(|error| {
                panic!("agent did not emit {expected}: {error}; {}", self.stderr)
            });
            self.stderr.push_str(&line);
            self.stderr.push('\n');
            if line == expected {
                return;
            }
        }
    }

    fn signal(&self, signal: rustix::process::Signal) {
        let pid = i32::try_from(self.child.id())
            .ok()
            .and_then(rustix::process::Pid::from_raw)
            .expect("child pid");
        rustix::process::kill_process(pid, signal).expect("signal child");
    }

    fn finish(&mut self, code: i32) {
        loop {
            match self.events.recv_timeout(WAIT) {
                Ok(line) => {
                    self.stderr.push_str(&line);
                    self.stderr.push('\n');
                }
                Err(RecvTimeoutError::Disconnected) => break,
                Err(RecvTimeoutError::Timeout) => panic!("agent did not exit: {}", self.stderr),
            }
        }
        assert_eq!(self.child.wait().expect("child exit").code(), Some(code));
        let mut stdout = Vec::new();
        self.child
            .stdout
            .take()
            .expect("stdout pipe")
            .read_to_end(&mut stdout)
            .expect("stdout");
        assert!(stdout.is_empty(), "agent stdout must stay empty");
    }
}

impl Drop for Agent {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn password(vault: &mut Vault, title: &str, value: &str) {
    let id = vault
        .list(Scope::Active)
        .expect("rows")
        .iter()
        .find(|row| row.title == title)
        .expect("login")
        .id;
    let mut item = vault.get(id).expect("item");
    let ItemKind::Login(login) = &mut item.kind else {
        panic!("expected login");
    };
    login.password = Some(SecretText::from(value.to_owned()));
    vault.put(item).expect("update item");
    vault.sync_now().expect("publish update");
}

fn snapshot(output: &Path) -> Value {
    serde_json::from_slice(&std::fs::read(output.join("secrets.json")).expect("snapshot"))
        .expect("JSON snapshot")
}

#[test]
fn a_private_json_snapshot_resolves_all_fields_with_one_pull_per_vault() {
    let mut setup = setup();
    let initial = "quote\" slash\\ newline\n雪";
    password(&mut setup.a, "CI/Deploy", initial);
    let output = setup.dir.path().join("rendered");
    let fields = [
        format!("PASSWORD=rs-pass://{}/CI%2FDeploy/password", setup.a.id()),
        format!("USERNAME=rs-pass://{}/CI%2FDeploy/username", setup.a.id()),
        format!("OTHER=rs-pass://{}/Other/password", setup.b.id()),
    ];
    let mut agent = Agent::start(&setup, &output, &fields, 60);
    agent.event("agent: ready");
    assert_eq!(
        snapshot(&output),
        json!({"PASSWORD": initial, "USERNAME": "app", "OTHER": "b-pass"})
    );
    assert_eq!(
        std::fs::metadata(&output)
            .expect("directory")
            .permissions()
            .mode()
            & 0o777,
        0o700
    );
    assert_eq!(
        std::fs::metadata(output.join("secrets.json"))
            .expect("file")
            .permissions()
            .mode()
            & 0o777,
        0o600
    );
    assert_eq!(service_reads(&setup.a), 1, "one pull for both fields");
    let device = setup
        .a
        .audit(Timestamp(0), 500)
        .expect("first vault audit")
        .into_iter()
        .find(|entry| entry.reader == Reader::Service("ci".into()))
        .expect("service read")
        .device;
    assert_eq!(
        setup
            .b
            .audit(Timestamp(0), 500)
            .expect("second vault audit")
            .iter()
            .filter(|entry| entry.device == device)
            .count(),
        1,
        "the same service device pulls the second vault once"
    );
    agent.signal(rustix::process::Signal::TERM);
    agent.finish(0);
    assert!(!output.exists());
    assert!(!setup.dir.path().join("no-local-vault").exists());
    for private in [initial, "b-pass", &fields[0], &fields[1], &fields[2]] {
        assert!(!agent.stderr.contains(private), "private content in stderr");
    }
}

#[test]
fn relay_changes_refresh_a_complete_snapshot_and_revocation_removes_it() {
    let mut setup = setup();
    let output = setup.dir.path().join("rendered");
    let fields = [
        format!("PASSWORD=rs-pass://{}/CI%2FDeploy/password", setup.a.id()),
        format!("USERNAME=rs-pass://{}/CI%2FDeploy/username", setup.a.id()),
        format!("OTHER=rs-pass://{}/Other/password", setup.b.id()),
    ];
    let mut agent = Agent::start(&setup, &output, &fields, 1);
    agent.event("agent: ready");
    let before = std::fs::metadata(output.join("secrets.json"))
        .expect("initial file")
        .ino();
    password(&mut setup.a, "CI/Deploy", "rotated-secret");
    agent.event("agent: updated");
    assert_eq!(
        snapshot(&output),
        json!({"PASSWORD":"rotated-secret", "USERNAME":"app", "OTHER":"b-pass"})
    );
    assert_ne!(
        std::fs::metadata(output.join("secrets.json"))
            .expect("new snapshot")
            .ino(),
        before,
        "atomic rename replaces the file"
    );
    let member = setup.a.service_accounts().expect("service accounts")[0].0;
    setup.a.remove_member(member).expect("revoke account");
    setup.a.sync_now().expect("publish revocation");
    agent.finish(1);
    assert!(
        !output.exists(),
        "failure must remove the previous snapshot"
    );
    assert!(!setup.dir.path().join("no-local-vault").exists());
    for private in [
        "s3cret",
        "rotated-secret",
        "b-pass",
        &fields[0],
        &fields[1],
        &fields[2],
    ] {
        assert!(!agent.stderr.contains(private), "private content in stderr");
    }
}

#[test]
fn termination_removes_the_rendered_directory_without_printing_values() {
    let setup = setup();
    for signal in [rustix::process::Signal::TERM, rustix::process::Signal::INT] {
        let output = setup.dir.path().join("rendered");
        let fields = [format!(
            "PASSWORD=rs-pass://{}/CI%2FDeploy/password",
            setup.a.id()
        )];
        let mut agent = Agent::start(&setup, &output, &fields, 60);
        agent.event("agent: ready");
        agent.signal(signal);
        agent.finish(0);
        assert!(!output.exists());
        assert_eq!(agent.stderr, "agent: ready\n");
    }
}

#[test]
fn a_replaced_token_is_read_on_refresh_and_failure_removes_old_values() {
    let setup = setup();
    let output = setup.dir.path().join("rendered");
    let fields = [format!(
        "PASSWORD=rs-pass://{}/CI%2FDeploy/password",
        setup.a.id()
    )];
    let mut agent = Agent::start(&setup, &output, &fields, 1);
    agent.event("agent: ready");
    std::fs::write(&setup.token, "invalid-new-token").expect("replace token");
    agent.finish(1);
    assert!(!output.exists());
    for private in ["s3cret", "invalid-new-token", fields[0].as_str()] {
        assert!(!agent.stderr.contains(private));
    }
}

#[test]
fn missing_or_ambiguous_fields_never_publish_a_partial_snapshot() {
    let mut setup = setup();
    setup
        .a
        .put(login(setup.a.id(), "Duplicated", "one"))
        .expect("first");
    setup
        .a
        .put(login(setup.a.id(), "Duplicated", "two"))
        .expect("second");
    setup.a.sync_now().expect("publish duplicate titles");
    for item in ["Missing", "Duplicated"] {
        let output = setup.dir.path().join("rendered");
        let fields = [
            format!("FIRST=rs-pass://{}/CI%2FDeploy/password", setup.a.id()),
            format!("SECOND=rs-pass://{}/{item}/password", setup.a.id()),
        ];
        let mut agent = Agent::start(&setup, &output, &fields, 60);
        agent.finish(1);
        assert!(!output.exists());
        assert!(!agent.stderr.contains("agent: ready"));
        assert!(!agent.stderr.contains("s3cret"));
        assert!(!agent.stderr.contains(&fields[1]));
    }
}

#[test]
fn existing_directories_and_symlinks_are_preserved_instead_of_reused() {
    let setup = setup();
    let existing = setup.dir.path().join("existing");
    std::fs::create_dir(&existing).expect("existing directory");
    std::fs::write(existing.join("secrets.json"), "keep-me").expect("existing file");
    let link = setup.dir.path().join("link");
    symlink(&existing, &link).expect("directory symlink");
    let fields = [format!(
        "PASSWORD=rs-pass://{}/CI%2FDeploy/password",
        setup.a.id()
    )];
    for output in [&existing, &link] {
        let mut agent = Agent::start(&setup, output, &fields, 60);
        agent.finish(1);
        assert_eq!(
            std::fs::read_to_string(existing.join("secrets.json")).expect("existing content"),
            "keep-me"
        );
    }
    assert!(
        std::fs::symlink_metadata(&link)
            .expect("preserved link")
            .is_symlink()
    );
    assert_eq!(service_reads(&setup.a), 0, "refuse before network reads");
}

#[test]
fn malformed_bindings_and_vault_flags_fail_before_credentials_or_output() {
    let dir = tempfile::tempdir().expect("directory");
    let output = dir.path().join("rendered");
    for fields in [
        vec!["NOEQUALS"],
        vec!["9BAD=rs-pass://a/b/c"],
        vec!["NAME=not-a-reference"],
        vec!["NAME=rs-pass://a/b/c", "NAME=rs-pass://a/b/d"],
    ] {
        let mut command = bare();
        command
            .args([
                "agent",
                "--token-file",
                "/nonexistent/credential",
                "--output-dir",
            ])
            .arg(&output)
            .env_remove("RS_PASS_SERVICE_TOKEN");
        for field in fields {
            command.arg("--field").arg(field);
        }
        command.assert().code(2).stdout("");
        assert!(!output.exists());
    }
    bare()
        .args([
            "--no-keystore",
            "agent",
            "--field",
            "NAME=rs-pass://a/b/c",
            "--output-dir",
        ])
        .arg(&output)
        .assert()
        .code(2)
        .stdout("");
    assert!(!output.exists());
}

#[test]
fn invalid_unicode_or_missing_environment_credentials_never_appear_in_errors() {
    let dir = tempfile::tempdir().expect("directory");
    let output = dir.path().join("rendered");
    let reference = "rs-pass://aaaa0000-0000-4000-8000-000000000000/private/password";
    let binding = format!("PASSWORD={reference}");
    let token = b"private-token-not-unicode-\xff";
    for credential in [Some(std::ffi::OsString::from_vec(token.to_vec())), None] {
        let mut command = bare();
        command
            .args(["agent", "--field", &binding, "--output-dir"])
            .arg(&output)
            .env_remove("RS_PASS_SERVICE_TOKEN")
            .env_remove("RS_PASS_LOG");
        if let Some(value) = credential {
            command.env("RS_PASS_SERVICE_TOKEN", value);
        }
        let result = command.assert().code(1).stdout("").get_output().clone();
        for private in [
            token.as_slice(),
            b"private-token-not-unicode-",
            reference.as_bytes(),
        ] {
            assert!(
                !result
                    .stderr
                    .windows(private.len())
                    .any(|bytes| bytes == private),
                "credential or reference leaked in error bytes"
            );
        }
        assert!(!output.exists(), "failed credential read leaves no output");
    }
}

/// Forwards setup and initial rendering, then holds an actual refresh request until dropped.
struct PausingRelay {
    url: String,
    pause: Arc<AtomicBool>,
    offline: Arc<AtomicBool>,
    blocked: Receiver<()>,
    stop: Option<tokio::sync::oneshot::Sender<()>>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl PausingRelay {
    fn start(server: &str) -> Self {
        let server = server
            .strip_prefix("http://")
            .expect("loopback relay")
            .to_owned();
        let (address, bound) = channel();
        let (blocked, receive) = channel();
        let (stop, stopped) = tokio::sync::oneshot::channel();
        let pause = Arc::new(AtomicBool::new(false));
        let paused = Arc::clone(&pause);
        let offline = Arc::new(AtomicBool::new(false));
        let unavailable = Arc::clone(&offline);
        let thread = std::thread::spawn(move || {
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("proxy runtime")
                .block_on(async move {
                    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
                        .await
                        .expect("proxy listener");
                    address
                        .send(listener.local_addr().expect("proxy address"))
                        .expect("bound event");
                    tokio::pin!(stopped);
                    loop {
                        let (mut client, _) = tokio::select! {
                            _ = &mut stopped => break,
                            accepted = listener.accept() => accepted.expect("proxy accept"),
                        };
                        let paused = Arc::clone(&paused);
                        let unavailable = Arc::clone(&unavailable);
                        let blocked = blocked.clone();
                        let server = server.clone();
                        tokio::spawn(async move {
                            if unavailable.load(Ordering::Acquire) {
                                let _ = blocked.send(());
                            } else if paused.load(Ordering::Acquire) {
                                let mut byte = [0u8];
                                if client.peek(&mut byte).await.is_ok_and(|n| n > 0) {
                                    let _ = blocked.send(());
                                    std::future::pending::<()>().await;
                                }
                            } else if let Ok(mut upstream) =
                                tokio::net::TcpStream::connect(server).await
                            {
                                let _ =
                                    tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
                            }
                        });
                    }
                });
        });
        Self {
            url: format!("http://{}", bound.recv_timeout(WAIT).expect("proxy ready")),
            pause,
            offline,
            blocked: receive,
            stop: Some(stop),
            thread: Some(thread),
        }
    }

    fn go_offline(&self) {
        self.offline.store(true, Ordering::Release);
    }

    fn assert_no_request(&self) {
        assert!(matches!(
            self.blocked.try_recv(),
            Err(std::sync::mpsc::TryRecvError::Empty)
        ));
    }

    fn block_next_request(&self) {
        self.pause.store(true, Ordering::Release);
        self.blocked
            .recv_timeout(WAIT)
            .expect("active refresh request");
    }
}

impl Drop for PausingRelay {
    fn drop(&mut self) {
        let _ = self.stop.take().expect("stop sender").send(());
        self.thread
            .take()
            .expect("proxy thread")
            .join()
            .expect("proxy shutdown");
    }
}

#[test]
fn termination_during_an_active_pull_removes_the_snapshot_without_waiting_for_the_relay() {
    let dir = tempfile::tempdir().expect("directory");
    let relay = PausingRelay::start(&spawn_server(&dir.path().join("server.db")));
    let mut a = owner_vault(
        dir.path(),
        "a.rspass",
        &relay.url,
        "CI/Deploy",
        "held-pull-secret",
    );
    let b = owner_vault(dir.path(), "b.rspass", &relay.url, "Other", "unused");
    let token = a
        .create_service_account("ci", Role::Viewer)
        .expect("service account");
    a.sync_now().expect("publish membership");
    let token_path = dir.path().join("token");
    std::fs::write(&token_path, token.as_bytes()).expect("token file");
    let setup = Setup {
        dir,
        a,
        b,
        token: token_path,
    };
    let output = setup.dir.path().join("rendered");
    let fields = [format!(
        "PASSWORD=rs-pass://{}/CI%2FDeploy/password",
        setup.a.id()
    )];
    let mut agent = Agent::start(&setup, &output, &fields, 1);
    agent.event("agent: ready");
    relay.block_next_request();
    assert_eq!(snapshot(&output), json!({"PASSWORD":"held-pull-secret"}));
    agent.signal(rustix::process::Signal::TERM);
    agent.finish(0);
    assert!(
        !output.exists(),
        "a stalled worker cannot keep or republish output"
    );
    assert_eq!(agent.stderr, "agent: ready\n");
}
