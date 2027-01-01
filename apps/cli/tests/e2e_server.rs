//! Sync server end to end (`mise run e2e:server`; docs/tech/tooling.md § End-to-end tests): the
//! server image from `apps/server/compose.yaml` and CLI devices on the host. Needs Docker, so the
//! tests are ignored by default. `RS_PASS_E2E_VARIANTS` (default `sqlite postgres`) picks the
//! variants, `RS_PASS_E2E_PORT` the host port (default: a free one).

use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use assert_cmd::cargo::cargo_bin_cmd;
use tempfile::TempDir;

const PASSWORD: &str = "e2e-orbit-velvet-cactus-lantern";

#[test]
#[ignore = "needs Docker: mise run e2e:server"]
fn sqlite_server_syncs_devices() {
    scenario("sqlite");
}

#[test]
#[ignore = "needs Docker: mise run e2e:server"]
fn postgres_server_syncs_devices() {
    scenario("postgres");
}

fn scenario(variant: &str) {
    let selected = env::var("RS_PASS_E2E_VARIANTS").unwrap_or_else(|_| "sqlite postgres".into());
    if !selected.split_whitespace().any(|v| v == variant) {
        eprintln!("{variant}: not in RS_PASS_E2E_VARIANTS");
        return;
    }
    let server = Server::up(variant);
    let work = TempDir::new().expect("temp dir");
    let devices = two_devices_converge(variant, &server.url, work.path());
    folder_to_server_switch(variant, &server.url, work.path());
    revoked_device_is_refused(variant, &devices);
}

/// Init, attach `--server`, join; concurrent edits of different fields and of the same secret
/// field converge, the losing value stays in history.
fn two_devices_converge(variant: &str, url: &str, work: &Path) -> [Device; 2] {
    let a = Device::init(work, "a");
    let id = a.out(
        &["add", "login", "--title", "Mail", "--username", "alice"],
        &["pw-1"],
    );
    let id = id.trim();
    a.out(&["sync", "attach", "--server", url], &[]);
    let status = a.out(&["sync", "status"], &[]);
    let vault_id = status
        .lines()
        .find_map(|l| l.strip_prefix("vault "))
        .unwrap_or_else(|| panic!("{variant}: no vault id in `sync status`: {status}"));
    let b = a.other(work, "b");
    b.out(
        &["sync", "join", "--server", url, "--vault-id", vault_id],
        &[],
    );
    assert_eq!(
        b.field(id, "username"),
        "alice",
        "{variant}: join did not bring the item"
    );

    a.out(&["edit", id, "--username", "bob"], &[]);
    b.edit_password(work, id, "pw-b");
    for d in [&a, &b, &a] {
        d.out(&["sync"], &[]);
    }
    assert_eq!(
        a.field(id, "username"),
        "bob",
        "{variant}: field merge (username)"
    );
    assert_eq!(
        a.field(id, "password"),
        "pw-b",
        "{variant}: field merge (password)"
    );
    for field in ["username", "password"] {
        assert_eq!(
            a.field(id, field),
            b.field(id, field),
            "{variant}: {field} differs"
        );
    }

    same_secret_edits_converge(variant, work, [&a, &b], id);
    [a, b]
}

/// Concurrent edits of one secret field on both devices: one value wins on both, the other
/// stays in history.
fn same_secret_edits_converge(variant: &str, work: &Path, [a, b]: [&Device; 2], id: &str) {
    a.edit_password(work, id, "pw-a2");
    b.edit_password(work, id, "pw-b2");
    for d in [a, b, a] {
        d.out(&["sync"], &[]);
    }
    assert_eq!(
        a.field(id, "password"),
        b.field(id, "password"),
        "{variant}: password differs"
    );
    let history = a.out(&["history", id], &[]);
    assert!(
        history.lines().count() > 1,
        "{variant}: losing value not in history: {history}"
    );
}

/// A vault synced through a folder switches both devices to the server (`sync detach`).
fn folder_to_server_switch(variant: &str, url: &str, work: &Path) {
    let c = Device::init(work, "c");
    let shared = work.join("shared");
    fs::create_dir_all(&shared).expect("shared folder");
    let shared = shared.to_str().expect("utf-8 path");
    let note = c.out(&["add", "login", "--title", "Folder"], &["n-1"]);
    let note = note.trim();
    c.out(&["sync", "attach", shared], &[]);
    let d = c.other(work, "d");
    d.out(&["sync", "join", shared], &[]);
    for device in [&c, &d] {
        device.out(&["sync", "detach"], &[]);
        device.out(&["sync", "attach", "--server", url], &[]);
    }
    d.edit_password(work, note, "n-2");
    d.out(&["sync"], &[]);
    c.out(&["sync"], &[]);
    assert_eq!(
        c.field(note, "password"),
        "n-2",
        "{variant}: switch: change did not arrive"
    );
}

fn revoked_device_is_refused(variant: &str, [a, b]: &[Device; 2]) {
    let devices = b.out(&["sync", "devices"], &[]);
    let b_id = devices
        .lines()
        .map(str::split_whitespace)
        .find_map(|mut words| (words.next() == Some("*")).then(|| words.next()).flatten())
        .unwrap_or_else(|| panic!("{variant}: no current device: {devices}"));
    a.out(&["sync", "revoke", &b_id[..8]], &[]);
    let refused = !b
        .cmd(&["sync"], &[])
        .output()
        .expect("run rs-pass")
        .status
        .success();
    assert!(refused, "{variant}: revoked device still syncs");
}

/// A CLI device: its vault file and the Secret Key of the account.
struct Device {
    vault: PathBuf,
    secret_key: String,
}

impl Device {
    /// `rs-pass init` at production cost; the Secret Key from its output.
    fn init(work: &Path, name: &str) -> Self {
        let vault = work.join(format!("{name}.rspass"));
        let mut init = cargo_bin_cmd!("rs-pass");
        init.args(["--password-stdin", "--no-keystore", "--vault"])
            .arg(&vault)
            .arg("init")
            .write_stdin(format!("{PASSWORD}\n"));
        let output = init.assert().success().get_output().stdout.clone();
        let output = String::from_utf8(output).expect("utf-8 stdout");
        let at = output
            .find("RP1-")
            .unwrap_or_else(|| panic!("no Secret Key from init: {output}"));
        let secret_key = output[at..]
            .split(|c: char| !(c.is_ascii_uppercase() || c.is_ascii_digit() || c == '-'))
            .next()
            .unwrap_or_default()
            .to_owned();
        Self { vault, secret_key }
    }

    /// Another device of the same account (vault file created by `sync join`).
    fn other(&self, work: &Path, name: &str) -> Self {
        Self {
            vault: work.join(format!("{name}.rspass")),
            secret_key: self.secret_key.clone(),
        }
    }

    /// `lines` follow master password and Secret Key on stdin.
    fn cmd(&self, args: &[&str], lines: &[&str]) -> assert_cmd::Command {
        let mut cmd = cargo_bin_cmd!("rs-pass");
        let mut stdin = format!("{PASSWORD}\n{}\n", self.secret_key);
        for line in lines {
            stdin.push_str(line);
            stdin.push('\n');
        }
        cmd.args(["--password-stdin", "--no-keystore", "--vault"])
            .arg(&self.vault)
            .args(args)
            .write_stdin(stdin);
        cmd
    }

    /// Stdout of a successful command.
    fn out(&self, args: &[&str], lines: &[&str]) -> String {
        let output = self
            .cmd(args, lines)
            .assert()
            .success()
            .get_output()
            .stdout
            .clone();
        String::from_utf8(output).expect("utf-8 stdout")
    }

    fn field(&self, id: &str, field: &str) -> String {
        self.out(&["get", id, "--field", field], &[])
            .trim_end()
            .to_owned()
    }

    fn edit_password(&self, work: &Path, id: &str, password: &str) {
        let file = work.join(password);
        fs::write(&file, format!("{password}\n")).expect("password file");
        let arg = format!("password={}", file.display());
        self.out(&["edit", id, "--from-file", &arg], &[]);
    }
}

/// One Compose project per variant; `down -v` on drop, also after a failed step.
struct Server {
    compose: Vec<String>,
    url: String,
}

impl Server {
    fn up(variant: &str) -> Self {
        let file = Path::new(env!("CARGO_MANIFEST_DIR")).join("../server/compose.yaml");
        let mut compose = vec![
            "compose".to_owned(),
            "-p".to_owned(),
            format!("rs-pass-e2e-server-{variant}"),
            "-f".to_owned(),
            file.to_str().expect("utf-8 path").to_owned(),
        ];
        let services: &[&str] = match variant {
            "sqlite" => &["server"],
            "postgres" => {
                compose.extend(["--profile".to_owned(), "postgres".to_owned()]);
                &["server-postgres", "postgres"]
            }
            _ => panic!("unknown variant {variant}"),
        };
        let mut server = Self {
            compose,
            url: String::new(),
        };
        let port = env::var("RS_PASS_E2E_PORT").unwrap_or_else(|_| "0".into());
        let up = server
            .compose(&["up", "-d", "--build", "--wait"])
            .args(services)
            .env("RS_PASS_HOST_PORT", port)
            .status()
            .expect("run docker");
        assert!(up.success(), "{variant}: docker compose up: {up}");
        let mapped = server
            .compose(&["port", services[0], "8080"])
            .output()
            .expect("run docker");
        assert!(
            mapped.status.success(),
            "{variant}: docker compose port: {}",
            mapped.status
        );
        let mapped = String::from_utf8(mapped.stdout).expect("utf-8 stdout");
        let host_port = mapped.trim().rsplit(':').next().unwrap_or_default();
        server.url = format!("http://127.0.0.1:{host_port}");
        server
    }

    fn compose(&self, args: &[&str]) -> Command {
        let mut command = Command::new("docker");
        command.args(&self.compose).args(args);
        command
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.compose(&["down", "-v", "--remove-orphans"]).output();
    }
}
