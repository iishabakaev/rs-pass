//! Unlock session (`rs-pass unlock` / `lock`). Commands under test run without
//! `--password-stdin` and without a terminal: one that would prompt fails, so success
//! means the session unlocked it.

use std::path::{Path, PathBuf};
use std::process::Stdio;

use assert_cmd::Command;
use predicates::prelude::*;
use serde_json::{Value, json};

use super::flow::{read_only_stdout, run_with_credentials};
use crate::Vault;

const SECRET: &str = "hunter2-Secret!";

/// Vault with one login `GitHub`, and its data dir (session socket).
fn vault_with_login() -> (Vault, PathBuf) {
    let vault = Vault::init();
    vault.out(&["add", "login", "--title", "GitHub"], &[SECRET]);
    let data = vault.dir.path().join("data");
    (vault, data)
}

/// `eval "$(rs-pass unlock)"`: the socket path it exports.
fn unlock(vault: &Vault, data: &Path) -> String {
    unlock_with_policy(vault, data, None)
}

fn unlock_with_policy(vault: &Vault, data: &Path, policy: Option<&Path>) -> String {
    let mut command = vault.cmd(&["unlock", "--timeout", "1m"], &[]);
    if let Some(path) = policy {
        command.arg("--mcp-policy").arg(path);
    }
    let output = command
        .env_remove("RS_PASS_SESSION")
        .env_remove("RS_PASS_SECRET_KEY_FILE")
        .env("RS_PASS_DATA_DIR", data)
        .assert()
        .success()
        .get_output()
        .clone();
    let stdout = String::from_utf8(output.stdout).expect("utf-8");
    let quoted = stdout
        .strip_prefix("RS_PASS_SESSION='")
        .and_then(|rest| rest.split_once("'; export RS_PASS_SESSION;"))
        .unwrap_or_else(|| panic!("unexpected output {stdout:?}"));
    quoted.0.to_owned()
}

/// Command in the shell that ran `unlock`.
fn in_session(vault: &Vault, data: &Path, socket: &str, args: &[&str]) -> Command {
    let mut cmd = crate::bare();
    cmd.env("RS_PASS_DATA_DIR", data)
        .env("RS_PASS_SESSION", socket)
        .args(["--no-keystore", "--vault"])
        .arg(&vault.path)
        .args(args);
    cmd
}

fn lock(data: &Path, socket: &str) {
    crate::bare()
        .env("RS_PASS_DATA_DIR", data)
        .env("RS_PASS_SESSION", socket)
        .arg("lock")
        .assert()
        .success()
        .stderr("locked\n");
}

#[test]
fn session_unlock_then_lock() {
    let (vault, data) = vault_with_login();
    let socket = unlock(&vault, &data);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&socket)
            .expect("socket")
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600);
    }
    let get = ["get", "GitHub", "--field", "password"];
    in_session(&vault, &data, &socket, &get)
        .assert()
        .success()
        .stdout(format!("{SECRET}\n"));

    // --password-stdin never uses the session: an empty stdin has no master password.
    in_session(&vault, &data, &socket, &["--password-stdin", "list"])
        .write_stdin("")
        .assert()
        .failure()
        .stderr(predicate::str::contains("master password is empty"));

    lock(&data, &socket);
    assert!(!Path::new(&socket).exists(), "socket removed");
    in_session(&vault, &data, &socket, &get)
        .assert()
        .failure()
        .stderr(predicate::str::contains("Master password"));
}

#[test]
fn export_asks_the_master_password() {
    let (vault, data) = vault_with_login();
    let socket = unlock(&vault, &data);
    let file = vault.dir.path().join("out.csv");
    in_session(&vault, &data, &socket, &["export"])
        .arg(&file)
        .args(["--format", "csv", "--yes"])
        .assert()
        .failure()
        .stderr(predicate::str::contains("Master password"));
    assert!(!file.exists());
    lock(&data, &socket);
}

#[test]
fn too_many_reveals_end_the_session() {
    let (vault, data) = vault_with_login();
    let socket = unlock(&vault, &data);
    let get = ["get", "GitHub", "--field", "password"];
    // Listing reads no secret and never counts.
    in_session(&vault, &data, &socket, &["list"])
        .assert()
        .success();
    for _ in 0..20 {
        in_session(&vault, &data, &socket, &get).assert().success();
    }
    in_session(&vault, &data, &socket, &get)
        .assert()
        .failure()
        .stdout("")
        .stderr(predicate::str::contains("unlock session ended"));
    assert!(!Path::new(&socket).exists(), "agent gone");
}

#[test]
fn session_of_another_account_is_skipped() {
    let (vault, data) = vault_with_login();
    let socket = unlock(&vault, &data);
    let other = Vault::init();
    in_session(&other, &data, &socket, &["list"])
        .assert()
        .failure()
        .stderr(predicate::str::contains("does not open this vault"))
        .stderr(predicate::str::contains("Master password"));
    lock(&data, &socket);
}

fn session_search(data: &Path) -> Value {
    use std::io::{BufRead as _, BufReader, Write as _};

    let mut child = std::process::Command::new(env!("CARGO_BIN_EXE_rs-pass"))
        .args(["mcp", "--backend", "session"])
        .env("RS_PASS_DATA_DIR", data)
        .env_remove("RS_PASS_SESSION")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .expect("session MCP");
    let mut input = child.stdin.take().expect("stdin");
    let mut output = BufReader::new(child.stdout.take().expect("stdout"));
    let mut result = Value::Null;
    for request in [
        json!({"jsonrpc":"2.0", "id":1, "method":"initialize", "params":{
            "protocolVersion":"2025-06-18", "capabilities":{},
            "clientInfo":{"name":"session-test", "version":"1"}
        }}),
        json!({"jsonrpc":"2.0", "method":"notifications/initialized"}),
        json!({"jsonrpc":"2.0", "id":2, "method":"tools/call", "params":{
            "name":"search", "arguments":{"query":"Granted"}
        }}),
    ] {
        writeln!(input, "{request}").expect("MCP request");
        if let Some(id) = request.get("id") {
            loop {
                let mut line = String::new();
                assert!(output.read_line(&mut line).expect("reply") > 0);
                let mut reply: Value = serde_json::from_str(&line).expect("JSON reply");
                if reply["id"] == *id {
                    result = reply["result"].take();
                    break;
                }
            }
        }
    }
    drop(input);
    assert!(child.wait().expect("wait for MCP").success());
    result
}

fn granted_vault() -> (Vault, PathBuf) {
    let vault = Vault::init();
    let id = vault.out(&["add", "login", "--title", "Granted"], &[SECRET]);
    let policy = vault.dir.path().join("mcp.json");
    std::fs::write(&policy, json!({"items":[id.trim()]}).to_string()).expect("policy");
    (vault, policy)
}

#[test]
fn successful_replacement_allows_the_new_session_until_lock() {
    let (a, data) = vault_with_login();
    let (b, policy) = granted_vault();
    let socket = unlock(&a, &data);
    let replacement = unlock_with_policy(&b, &data, Some(&policy));
    let search = session_search(&data);
    let access = in_session(&b, &data, &socket, &["list"])
        .output()
        .expect("list");
    lock(&data, &replacement);
    assert_eq!(replacement, socket);
    assert!(access.status.success());
    assert_ne!(search["isError"], true);
    assert!(
        search["content"][0]["text"]
            .as_str()
            .is_some_and(|s| s.contains("Granted"))
    );
    assert!(!Path::new(&socket).exists());
}

#[test]
fn closed_stdout_cancels_only_the_new_session() {
    failed_export(Stdio::piped());
}

#[test]
fn read_only_stdout_cancels_only_the_new_session() {
    failed_export(read_only_stdout());
}

fn failed_export(stdout: Stdio) {
    let (a, data) = vault_with_login();
    let (b, policy) = granted_vault();
    let socket = unlock(&a, &data);
    let other_data = b.dir.path().join("other");
    let other = unlock(&a, &other_data);
    let mut command = std::process::Command::new(env!("CARGO_BIN_EXE_rs-pass"));
    command
        .env("RS_PASS_DATA_DIR", &data)
        .env("RS_PASS_SESSION", &other)
        .env_remove("RS_PASS_SECRET_KEY_FILE")
        .args(["--password-stdin", "--no-keystore", "--vault"])
        .arg(&b.path)
        .args(["unlock", "--timeout", "1m", "--mcp-policy"])
        .arg(&policy);
    let output = run_with_credentials(&mut command, &b, stdout);
    let access = in_session(&b, &data, &socket, &["list"])
        .output()
        .expect("list");
    let search = session_search(&data);
    let listening = std::os::unix::net::UnixStream::connect(&socket).is_ok();
    let unrelated = in_session(&a, &other_data, &other, &["list"])
        .output()
        .expect("other profile");
    // Close both test profiles even when testing a build that left B running.
    crate::bare()
        .env("RS_PASS_DATA_DIR", &data)
        .env("RS_PASS_SESSION", &other)
        .arg("lock")
        .assert()
        .success();
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.code(), Some(1));
    assert!(stderr.contains("cannot print the session export"));
    assert!(
        !listening,
        "a session is still listening at the previous address"
    );
    assert!(
        !access.status.success(),
        "vault B opened through the old address"
    );
    assert!(unrelated.status.success(), "another profile was locked");
    assert_eq!(search["isError"], true);
    assert_eq!(
        search["content"][0]["text"],
        "The rs-pass CLI unlock session is unavailable."
    );
}

/// The agent writes no core file, and same-user processes cannot read its memory.
#[cfg(target_os = "linux")]
#[test]
fn agent_is_not_dumpable() {
    use std::os::unix::fs::MetadataExt as _;

    let (vault, data) = vault_with_login();
    let socket = unlock(&vault, &data);
    let pid = agent_pid(&socket);
    let limits = std::fs::read_to_string(format!("/proc/{pid}/limits")).expect("limits");
    let core: Vec<&str> = limits
        .lines()
        .find(|l| l.starts_with("Max core file size"))
        .expect("core limit")
        .split_whitespace()
        .collect();
    assert_eq!(core[4..6], ["0", "0"], "soft and hard core limit");
    // Root reads any process; a non-dumpable one is closed to its own user only.
    if std::fs::metadata(vault.dir.path()).expect("dir").uid() != 0 {
        let environ = std::fs::read(format!("/proc/{pid}/environ"));
        assert_eq!(
            environ.map_err(|e| e.kind()).err(),
            Some(std::io::ErrorKind::PermissionDenied)
        );
    }
    lock(&data, &socket);
}

/// Pid of the `session-agent` process listening on `socket`.
#[cfg(target_os = "linux")]
fn agent_pid(socket: &str) -> u32 {
    std::fs::read_dir("/proc")
        .expect("/proc")
        .filter_map(|e| e.ok()?.file_name().to_str()?.parse::<u32>().ok())
        .find(|pid| {
            let cmdline = std::fs::read(format!("/proc/{pid}/cmdline")).unwrap_or_default();
            let args: Vec<&[u8]> = cmdline.split(|b| *b == 0).collect();
            args.contains(&b"session-agent".as_slice()) && args.contains(&socket.as_bytes())
        })
        .expect("agent process")
}

/// `read` and `rs-pass://` references in `secrets` files count like `get --field`.
#[test]
fn references_count_as_reveals() {
    let (vault, data) = vault_with_login();
    let socket = unlock(&vault, &data);
    let plain = vault.dir.path().join("app.env");
    std::fs::write(&plain, "TOKEN=rs-pass://-/GitHub/password\n").expect("write");
    let file = vault.dir.path().join("app.rs-pass.env");
    in_session(&vault, &data, &socket, &["secrets", "encrypt"])
        .arg(&plain)
        .arg("-o")
        .arg(&file)
        .assert()
        .success();
    let file = file.to_str().expect("utf-8");
    let exec_env = [
        "secrets",
        "exec-env",
        file,
        "--",
        "sh",
        "-c",
        "printf %s \"$TOKEN\"",
    ];
    in_session(&vault, &data, &socket, &exec_env)
        .assert()
        .success()
        .stdout(SECRET);
    let resolved = format!("TOKEN={SECRET}\n");
    let decrypt = ["secrets", "decrypt", file, "--resolve"];
    in_session(&vault, &data, &socket, &decrypt)
        .assert()
        .success()
        .stdout(resolved.clone());
    let exec_file = ["secrets", "exec-file", file, "--", "cat", "{}"];
    in_session(&vault, &data, &socket, &exec_file)
        .assert()
        .success()
        .stdout(resolved);
    // 3 reveals so far; the limit allows 20 per minute.
    let read = ["read", "rs-pass://-/GitHub/password"];
    for _ in 0..17 {
        in_session(&vault, &data, &socket, &read)
            .assert()
            .success()
            .stdout(format!("{SECRET}\n"));
    }
    in_session(&vault, &data, &socket, &read)
        .assert()
        .failure()
        .stdout("")
        .stderr(predicate::str::contains("unlock session ended"));
    assert!(!Path::new(&socket).exists(), "agent gone");
}
