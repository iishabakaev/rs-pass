//! Native Windows snapshot lifecycle; no signal is broadcast to the test console.

use std::io::{BufRead as _, BufReader, Read as _};
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::sync::mpsc::{Receiver, RecvTimeoutError, channel};
use std::time::Duration;

use rs_pass_model::{ItemKind, SecretText};
use rs_pass_vault::Scope;
use serde_json::json;

use super::super::{Setup, service_reads, setup};
use crate::bare;

mod files;

const WAIT: Duration = Duration::from_secs(20);

struct Snapshot {
    child: Child,
    events: Receiver<String>,
    stderr: String,
}

fn command(setup: &Setup, output: &Path) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_rs-pass"));
    command
        .args(["agent", "--token-file"])
        .arg(&setup.token)
        .arg("--output-dir")
        .arg(output)
        .args(["--refresh", "1"])
        .env_remove("RS_PASS_SERVICE_TOKEN")
        .env_remove("RS_PASS_LOG")
        .env("RS_PASS_DATA_DIR", setup.dir.path().join("no-local-vault"))
        .env("RS_PASS_VAULT", "ignored-environment-vault")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    command
}

impl Snapshot {
    fn start(mut command: Command) -> Self {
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

    fn finish_error(&mut self) {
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
        assert_eq!(self.child.wait().expect("child exit").code(), Some(1));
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

impl Drop for Snapshot {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn password(setup: &mut Setup, value: &str) {
    let id = setup.a.list(Scope::Active).expect("rows")[0].id;
    let mut item = setup.a.get(id).expect("login");
    let ItemKind::Login(login) = &mut item.kind else {
        panic!("expected login");
    };
    login.password = Some(SecretText::from(value.to_owned()));
    setup.a.put(item).expect("update");
    setup.a.sync_now().expect("publish");
}

#[test]
fn json_snapshot_refreshes_complete_values_and_token_failure_removes_output() {
    let mut setup = setup();
    let first = "first \"quote\" \\ newline\n雪";
    password(&mut setup, first);
    let output = setup.dir.path().join("rendered");
    let reference = format!("PASSWORD=rs-pass://{}/CI%2FDeploy/password", setup.a.id());
    let mut command = command(&setup, &output);
    command
        .args(["--field", &reference])
        .arg("--field")
        .arg(format!(
            "USERNAME=rs-pass://{}/CI%2FDeploy/username",
            setup.a.id()
        ));
    let mut agent = Snapshot::start(command);
    agent.event("agent: ready");
    let read = || {
        serde_json::from_slice::<serde_json::Value>(
            &std::fs::read(output.join("secrets.json")).expect("snapshot"),
        )
        .expect("complete JSON")
    };
    assert_eq!(read(), json!({"PASSWORD": first, "USERNAME": "app"}));
    let second = "changed \"quote\" \\ newline\n雪";
    password(&mut setup, second);
    agent.event("agent: updated");
    assert_eq!(read(), json!({"PASSWORD": second, "USERNAME": "app"}));
    assert!(service_reads(&setup.a) >= 2, "fresh pulls across cycles");
    std::fs::write(&setup.token, "private-invalid-token").expect("invalidate token");
    agent.finish_error();
    assert!(!output.exists());
    assert!(!setup.dir.path().join("no-local-vault").exists());
    for private in [first, second, reference.as_str(), "private-invalid-token"] {
        assert!(!agent.stderr.contains(private), "private input leaked");
    }
}

#[test]
fn template_inserts_literal_values_once_and_validates_before_credentials() {
    let mut setup = setup();
    let secret = "quote\" slash\\ newline\n雪 {{USERNAME}}";
    password(&mut setup, secret);
    let template = setup.dir.path().join("private-template");
    let source = "password={{PASSWORD}}\nuser={{USERNAME}}\nescape={{{{PASSWORD}}\n";
    std::fs::write(&template, source).expect("template");
    let output = setup.dir.path().join("rendered");
    let mut command = command(&setup, &output);
    command.arg("--template").arg(&template);
    for name in ["PASSWORD", "USERNAME"] {
        command.arg("--field").arg(format!(
            "{name}=rs-pass://{}/CI%2FDeploy/{}",
            setup.a.id(),
            name.to_ascii_lowercase()
        ));
    }
    let mut agent = Snapshot::start(command);
    agent.event("agent: ready");
    assert_eq!(
        std::fs::read_to_string(output.join("secrets.txt")).expect("rendered template"),
        format!("password={secret}\nuser=app\n") + "escape={{PASSWORD}}\n"
    );
    assert_eq!(std::fs::read_to_string(&template).expect("source"), source);
    std::fs::write(&template, "{{UNKNOWN}}").expect("invalid template");
    agent.finish_error();
    assert!(!output.exists());
    assert!(agent.stderr.contains("unknown or invalid placeholder"));
    let failed = bare()
        .args(["agent", "--token-file"])
        .arg(setup.dir.path().join("private-missing-token"))
        .arg("--template")
        .arg(&template)
        .arg("--field")
        .arg(format!(
            "PASSWORD=rs-pass://{}/CI%2FDeploy/password",
            setup.a.id()
        ))
        .arg("--output-dir")
        .arg(&output)
        .timeout(WAIT)
        .assert()
        .code(1)
        .stdout("")
        .get_output()
        .stderr
        .clone();
    assert!(
        String::from_utf8(failed)
            .expect("UTF-8 error")
            .contains("unknown or invalid placeholder")
    );
    assert!(!output.exists());
    for private in [secret, source, "private-template", "private-missing-token"] {
        assert!(!agent.stderr.contains(private), "private input leaked");
    }
}

#[test]
fn existing_output_is_never_adopted_and_missing_credentials_remove_new_output() {
    let dir = tempfile::tempdir().expect("directory");
    let output = dir.path().join("rendered");
    let missing = dir.path().join("private-missing-token");
    let reference = "PASSWORD=rs-pass://aaaa0000-0000-4000-8000-000000000000/private/password";
    std::fs::create_dir(&output).expect("existing output");
    std::fs::write(output.join("unrelated"), b"must stay").expect("existing contents");
    bare()
        .args(["agent", "--token-file"])
        .arg(&missing)
        .args(["--field", reference, "--output-dir"])
        .arg(&output)
        .timeout(WAIT)
        .assert()
        .code(1)
        .stdout("");
    assert_eq!(
        std::fs::read(output.join("unrelated")).expect("retained"),
        b"must stay"
    );
    let fresh = dir.path().join("fresh");
    bare()
        .args(["agent", "--token-file"])
        .arg(&missing)
        .args(["--field", reference, "--output-dir"])
        .arg(&fresh)
        .timeout(WAIT)
        .assert()
        .code(1)
        .stdout("");
    assert!(!fresh.exists());
}
