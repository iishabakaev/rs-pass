//! Environment delivery supervises the direct child and never publishes plaintext files.

use std::io::{BufRead as _, BufReader, Write as _};
use std::process::{ChildStdin, Command, Stdio};
use std::sync::mpsc::{Receiver, RecvTimeoutError, channel};

use rs_pass_vault::Role;
use rustix::process::{Pid, Signal};

use super::{
    Agent, PausingRelay, Setup, WAIT, owner_vault, password, service_reads, setup, spawn_server,
};
use crate::bare;

const CHILD: &str = r#"
trap 'printf "%s\0" stopped; exit 0' TERM
printf '%s\0' "$$" "$PASSWORD" "$USERNAME" "${RS_PASS_SERVICE_TOKEN+x}" "$INHERITED" "$1"
while IFS= read -r line; do :; done
"#;
const LITERAL: &str = "literal $PASSWORD $(exit 91) {{PASSWORD}}";

struct EnvironmentAgent {
    agent: Agent,
    output: Receiver<Vec<u8>>,
    // Keep the shell fixture blocked in builtin read, without child processes or sleeps.
    input: ChildStdin,
}

impl EnvironmentAgent {
    fn start(setup: &Setup, fields: &[String], script: &str, refresh: u64) -> Self {
        let mut command = Command::new(env!("CARGO_BIN_EXE_rs-pass"));
        command
            .args(["agent", "--token-file"])
            .arg(&setup.token)
            .arg("--refresh")
            .arg(refresh.to_string())
            .env("RS_PASS_SERVICE_TOKEN", "private-inherited-token")
            .env("PASSWORD", "inherited-password")
            .env("INHERITED", "kept-variable")
            .env_remove("RS_PASS_LOG")
            .env("RS_PASS_DATA_DIR", setup.dir.path().join("no-local-vault"))
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        for field in fields {
            command.arg("--env").arg(field);
        }
        command.args(["--", "/bin/sh", "-c", script, "fixture", LITERAL]);
        let mut child = command.spawn().expect("environment agent");
        let stderr = child.stderr.take().expect("stderr");
        let stdout = child.stdout.take().expect("stdout");
        let input = child.stdin.take().expect("stdin");
        let (send, events) = channel();
        std::thread::spawn(move || {
            for line in BufReader::new(stderr).lines() {
                if send.send(line.expect("stderr line")).is_err() {
                    break;
                }
            }
        });
        let (send, output) = channel();
        std::thread::spawn(move || {
            let mut reader = BufReader::new(stdout);
            loop {
                let mut bytes = Vec::new();
                if reader.read_until(0, &mut bytes).expect("child output") == 0 {
                    break;
                }
                assert_eq!(bytes.pop(), Some(0), "complete child record");
                if send.send(bytes).is_err() {
                    break;
                }
            }
        });
        Self {
            agent: Agent {
                child,
                events,
                stderr: String::new(),
            },
            output,
            input,
        }
    }

    fn next(&self) -> Vec<u8> {
        self.output.recv_timeout(WAIT).expect("child record")
    }

    fn snapshot(&self) -> (Pid, Vec<u8>) {
        let raw = String::from_utf8(self.next()).expect("PID text");
        let pid = Pid::from_raw(raw.parse().expect("PID")).expect("positive PID");
        let value = self.next();
        assert_eq!(self.next(), b"app");
        assert!(
            self.next().is_empty(),
            "child must not inherit the service token"
        );
        assert_eq!(self.next(), b"kept-variable");
        assert_eq!(self.next(), LITERAL.as_bytes(), "literal command arguments");
        (pid, value)
    }

    fn finish(&mut self, code: i32) {
        loop {
            match self.agent.events.recv_timeout(WAIT) {
                Ok(line) => {
                    self.agent.stderr.push_str(&line);
                    self.agent.stderr.push('\n');
                }
                Err(RecvTimeoutError::Disconnected) => break,
                Err(RecvTimeoutError::Timeout) => {
                    panic!("agent did not exit: {}", self.agent.stderr)
                }
            }
        }
        assert_eq!(
            self.agent.child.wait().expect("agent exit").code(),
            Some(code)
        );
        assert!(matches!(
            self.output.recv_timeout(WAIT),
            Err(RecvTimeoutError::Disconnected)
        ));
    }
}

fn fields(setup: &Setup) -> [String; 2] {
    [
        format!("PASSWORD=rs-pass://{}/CI%2FDeploy/password", setup.a.id()),
        format!("USERNAME=rs-pass://{}/CI%2FDeploy/username", setup.a.id()),
    ]
}

fn stopped(pid: Pid) {
    assert_eq!(
        rustix::process::test_kill_process(pid),
        Err(rustix::io::Errno::SRCH)
    );
}

#[test]
fn environment_delivery_preserves_raw_values_literal_arguments_and_inherited_stdio() {
    let mut setup = setup();
    let secret = "quotes\" slash\\ newline\n雪 {{USERNAME}} $PASSWORD";
    password(&mut setup.a, "CI/Deploy", secret);
    let fields = fields(&setup);
    let mut agent = EnvironmentAgent::start(&setup, &fields, CHILD, 60);
    agent.agent.event("agent: ready");
    let (pid, value) = agent.snapshot();
    assert_eq!(value, secret.as_bytes());
    assert_eq!(service_reads(&setup.a), 1, "one pull for both values");
    agent.agent.signal(Signal::TERM);
    assert_eq!(agent.next(), b"stopped");
    agent.finish(0);
    stopped(pid);
    assert!(!setup.dir.path().join("no-local-vault").exists());
    assert_eq!(agent.agent.stderr, "agent: ready\n");
}

#[test]
fn changed_values_restart_after_old_child_exits_and_token_refresh_failure_stops_replacement() {
    let mut setup = setup();
    let mut agent = EnvironmentAgent::start(&setup, &fields(&setup), CHILD, 1);
    agent.agent.event("agent: ready");
    let (first, value) = agent.snapshot();
    assert_eq!(value, b"s3cret");
    password(&mut setup.a, "CI/Deploy", "fresh-environment-secret");
    agent.agent.event("agent: updated");
    assert_eq!(
        agent.next(),
        b"stopped",
        "old child exits before replacement starts"
    );
    let (second, value) = agent.snapshot();
    assert_ne!(first, second);
    stopped(first);
    assert_eq!(value, b"fresh-environment-secret");
    std::fs::write(&setup.token, "private-invalid-replacement-token").expect("replace token");
    assert_eq!(agent.next(), b"stopped");
    agent.finish(1);
    stopped(second);
    for private in [
        "fresh-environment-secret",
        "private-invalid-replacement-token",
    ] {
        assert!(!agent.agent.stderr.contains(private));
    }
}

#[test]
fn unchanged_values_keep_child_but_fresh_membership_removal_stops_it() {
    let mut setup = setup();
    let member = setup.a.service_accounts().expect("service accounts")[0].0;
    let mut agent = EnvironmentAgent::start(&setup, &fields(&setup), CHILD, 1);
    agent.agent.event("agent: ready");
    let (pid, _) = agent.snapshot();
    let baseline = service_reads(&setup.a);
    let deadline = std::time::Instant::now() + WAIT;
    while service_reads(&setup.a) == baseline {
        assert!(std::time::Instant::now() < deadline, "fresh unchanged pull");
        std::thread::park_timeout(std::time::Duration::from_millis(20));
    }
    assert!(matches!(
        agent.output.try_recv(),
        Err(std::sync::mpsc::TryRecvError::Empty)
    ));
    assert!(rustix::process::test_kill_process(pid).is_ok());
    setup
        .a
        .remove_member(member)
        .expect("remove service account");
    setup.a.sync_now().expect("publish removal");
    assert_eq!(agent.next(), b"stopped");
    agent.finish(1);
    stopped(pid);
    assert!(!agent.agent.stderr.contains("agent: updated"));
}

#[test]
fn termination_during_a_blocked_pull_stops_a_child_that_ignores_term() {
    let (setup, relay) = pausing_setup();
    let script = CHILD.replace(
        "trap 'printf \"%s\\0\" stopped; exit 0' TERM",
        "trap '' TERM",
    );
    let mut agent = EnvironmentAgent::start(&setup, &fields(&setup), &script, 1);
    agent.agent.event("agent: ready");
    let (pid, value) = agent.snapshot();
    assert_eq!(value, b"held-pull-secret");
    relay.block_next_request();
    agent.agent.signal(Signal::INT);
    agent.finish(0);
    stopped(pid);
    assert_eq!(agent.agent.stderr, "agent: ready\n");
}

fn pausing_setup() -> (Setup, PausingRelay) {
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
    (
        Setup {
            dir,
            a,
            b,
            token: token_path,
        },
        relay,
    )
}

#[test]
fn child_exit_during_a_blocked_pull_stops_agent_without_waiting_for_the_relay() {
    let (setup, relay) = pausing_setup();
    let script = CHILD.replace(
        "while IFS= read -r line; do :; done",
        "while IFS= read -r line; do exit 37; done",
    );
    let mut agent = EnvironmentAgent::start(&setup, &fields(&setup), &script, 1);
    agent.agent.event("agent: ready");
    let (pid, _) = agent.snapshot();
    relay.block_next_request();
    agent.input.write_all(b"exit\n").expect("inherited stdin");
    agent.finish(37);
    stopped(pid);
    assert_eq!(agent.agent.stderr, "agent: ready\n");
}

#[test]
fn signal_during_replacement_grace_never_starts_a_new_child() {
    let mut setup = setup();
    let script = CHILD.replace(
        "trap 'printf \"%s\\0\" stopped; exit 0' TERM",
        "trap 'printf \"%s\\0\" stopping; trap \"\" TERM; while IFS= read -r line; do :; done' TERM",
    );
    let mut agent = EnvironmentAgent::start(&setup, &fields(&setup), &script, 1);
    agent.agent.event("agent: ready");
    let (pid, _) = agent.snapshot();
    password(&mut setup.a, "CI/Deploy", "replacement-not-started");
    assert_eq!(agent.next(), b"stopping", "old child entered TERM grace");
    agent.agent.signal(Signal::TERM);
    agent.finish(0);
    stopped(pid);
    assert_eq!(agent.agent.stderr, "agent: ready\n");
}

#[test]
fn a_refreshed_nul_value_stops_the_previous_child_without_replacement() {
    let mut setup = setup();
    let mut agent = EnvironmentAgent::start(&setup, &fields(&setup), CHILD, 1);
    agent.agent.event("agent: ready");
    let (pid, _) = agent.snapshot();
    password(&mut setup.a, "CI/Deploy", "private-refreshed-nul\0value");
    assert_eq!(agent.next(), b"stopped");
    agent.finish(1);
    stopped(pid);
    assert!(!agent.agent.stderr.contains("agent: updated"));
    assert!(!agent.agent.stderr.contains("private-refreshed-nul"));
}

#[test]
fn nul_values_never_start_a_child_and_startup_or_child_exit_status_is_reported() {
    let mut setup = setup();
    password(&mut setup.a, "CI/Deploy", "private-nul\0value");
    let mut agent = EnvironmentAgent::start(&setup, &fields(&setup), CHILD, 60);
    agent.finish(1);
    assert!(!agent.agent.stderr.contains("agent: ready"));
    assert!(!agent.agent.stderr.contains("private-nul"));
    password(&mut setup.a, "CI/Deploy", "valid-again");
    for (script, code) in [("exit 0", 0), ("exit 37", 37), ("kill -TERM $$", 1)] {
        let mut agent = EnvironmentAgent::start(&setup, &fields(&setup), script, 60);
        agent.finish(code);
    }
    let result = bare()
        .args(["agent", "--token-file"])
        .arg(&setup.token)
        .args([
            "--env",
            &fields(&setup)[0],
            "--",
            "/nonexistent/private-executable",
        ])
        .assert()
        .code(1)
        .get_output()
        .clone();
    assert_eq!(result.stdout, [] as [u8; 0]);
    assert!(!String::from_utf8_lossy(&result.stderr).contains("private-executable"));
}

#[test]
fn environment_bindings_and_conflicts_are_rejected_before_credentials_or_child_start() {
    let reference = "rs-pass://aaaa0000-0000-4000-8000-000000000000/private/password";
    for values in [
        vec!["NOEQUALS".to_owned()],
        vec![format!("9BAD={reference}")],
        vec!["NAME=not-a-reference".to_owned()],
        vec![format!("NAME={reference}"), format!("NAME={reference}")],
        vec![format!("RS_PASS_SERVICE_TOKEN={reference}")],
    ] {
        let mut command = bare();
        command.args(["agent", "--token-file", "/nonexistent/credential"]);
        for value in values {
            command.args(["--env", &value]);
        }
        command
            .args(["--", "/bin/sh", "-c", "exit 91"])
            .assert()
            .code(2)
            .stdout("");
    }
    for extra in [
        vec!["--field", "NAME=rs-pass://a/b/c"],
        vec!["--template", "template"],
        vec!["--secrets-file", "secrets.yaml"],
        vec!["--format", "json"],
        vec!["--resolve"],
        vec!["--output-dir", "unused"],
    ] {
        bare()
            .args(["agent", "--env", &format!("NAME={reference}")])
            .args(extra)
            .args(["--", "/bin/sh", "-c", "exit 91"])
            .assert()
            .code(2)
            .stdout("");
    }
    bare()
        .args(["agent", "--env", &format!("NAME={reference}")])
        .assert()
        .code(2);
    bare()
        .args(["agent", "--", "/bin/sh", "-c", "exit 91"])
        .assert()
        .code(2);
}
