//! Each invocation starts a real client with a private, initially empty profile.

use std::fs;
use std::io::Write as _;
use std::path::Path;
use std::process::{Command, Output, Stdio};

use rs_pass_model::ItemId;
use rs_pass_vault::{LocalVaultV2, Vault};
use secrecy::{ExposeSecret as _, SecretString};

use crate::PASSWORD;

mod login;

const OLD_TITLE: &str = "First itinerary";
const NEW_TITLE: &str = "Revised itinerary";
const OLD_BODY: &str = "Meet at platform four";
const NEW_BODY: &str = "Meet at platform six";

fn client(dir: &Path) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_rs-pass"));
    cmd.current_dir(dir)
        .env_remove("RS_PASS_SESSION")
        .env_remove("RS_PASS_VAULT")
        .env_remove("RS_PASS_SECRET_KEY_FILE")
        .env("RS_PASS_DATA_DIR", dir.join("profile"))
        .env("RS_PASS_LOG", "trace")
        .args(["--no-keystore", "--password-stdin"]);
    cmd
}

fn local(dir: &Path, path: &Path) -> Command {
    let mut cmd = client(dir);
    cmd.arg("--vault").arg(path).arg("local-v2");
    cmd
}

fn copies(dir: &Path, from: &str, to: &str) -> [Command; 2] {
    let mut create = local(dir, Path::new(from));
    create.args(["backup", "create", to]);
    let mut restore = local(dir, Path::new(to));
    restore.args(["backup", "restore", from]);
    [create, restore]
}

fn check_private(text: &str) {
    for private in [
        PASSWORD,
        "RP1-",
        "RP2-",
        OLD_TITLE,
        NEW_TITLE,
        OLD_BODY,
        NEW_BODY,
        "Final itinerary",
        "New stop",
    ]
    .into_iter()
    .chain(login::PRIVATE_FIELDS)
    {
        assert!(
            !text.contains(private.trim()),
            "private input entered diagnostics"
        );
    }
}

fn unchanged(path: &Path, original: &[u8]) -> bool {
    fs::read(path).expect("vault file") == original
}

fn invoke(cmd: &mut Command, lines: &[&str], stdout: Stdio) -> Output {
    // Path checks can exit before the first read. Queue the small fixture before spawn.
    let (input, mut writer) = std::io::pipe().expect("input pipe");
    assert!(lines.iter().map(|line| line.len() + 1).sum::<usize>() <= 512);
    for line in lines {
        writeln!(writer, "{line}").expect("input");
    }
    drop(writer);
    let output = cmd
        .stdin(input)
        .stdout(stdout)
        .stderr(Stdio::piped())
        .output()
        .expect("start client");
    check_private(&String::from_utf8_lossy(&output.stderr));
    output
}

#[track_caller]
fn run(cmd: &mut Command, lines: &[&str], code: i32) -> String {
    let output = invoke(cmd, lines, Stdio::piped());
    assert_eq!(output.status.code(), Some(code));
    if code != 0 {
        assert!(output.stdout.is_empty(), "failed command disclosed data");
    }
    String::from_utf8(output.stdout).unwrap_or_else(|_| panic!("invalid UTF-8 on stdout"))
}

#[track_caller]
fn list_rows(text: &str) -> Vec<serde_json::Value> {
    serde_json::from_str(text).unwrap_or_else(|_| panic!("expected a JSON list"))
}

fn field<'a>(kit: &'a str, label: &str) -> &'a str {
    kit.lines()
        .find_map(|line| line.strip_prefix(label))
        .expect("kit field")
        .trim()
}

#[test]
fn new_kit_reopens_current_and_previous_note_in_fresh_processes() {
    let dir = tempfile::tempdir().expect("private directory");
    let root = dir.path();
    let vault = root.join("notes.rspass");
    let log = root.join("client.log");
    let command = |path: &Path, args: &[&str], input: &[&str]| {
        run(
            local(root, path).arg("--log-file").arg(&log).args(args),
            input,
            0,
        )
    };
    let kit = command(&vault, &["init"], &[PASSWORD]);
    assert!(kit.contains("Emergency Kit V2"));
    assert!(!kit.contains(PASSWORD));
    let key = field(&kit, "Secret Key:");
    let pin = field(&kit, "Root Pin:");
    let credentials = [PASSWORD, key, pin];
    let id = command(&vault, &["add"], &[PASSWORD, key, pin, OLD_TITLE, OLD_BODY]);
    let id = id.trim();
    assert!(id.parse::<ItemId>().is_ok());
    let list = command(&vault, &["list"], &credentials);
    assert!(list.contains(id) && list.contains(OLD_TITLE) && !list.contains(OLD_BODY));
    command(
        &vault,
        &["edit", id],
        &[PASSWORD, key, pin, NEW_TITLE, NEW_BODY],
    );

    let backup = root.join("saved");
    let restored = root.join("restored");
    let original = fs::read(&vault).expect("original");
    assert_eq!(
        command(&vault, &["backup", "create", "saved"], &credentials).len(),
        0
    );
    assert!(unchanged(&vault, &original));
    fs::rename(&vault, root.join("offline")).expect("take original offline");
    let saved = fs::read(&backup).expect("encrypted backup");
    for private in [PASSWORD, key, OLD_TITLE, NEW_TITLE, OLD_BODY, NEW_BODY] {
        assert!(
            !saved
                .windows(private.len())
                .any(|part| part == private.as_bytes())
        );
    }
    assert_eq!(
        command(&restored, &["backup", "restore", "saved"], &credentials).len(),
        0
    );
    #[cfg(unix)]
    for path in [&backup, &restored] {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            fs::metadata(path).expect("copy").permissions().mode() & 0o077,
            0
        );
    }
    let list = command(&restored, &["list", "--json"], &credentials);
    let rows = list_rows(&list);
    assert_eq!(rows.len(), 1);
    assert!(rows[0]["id"] == id && rows[0]["title"] == NEW_TITLE);
    assert!(!list.contains(NEW_BODY));
    for (action, title, body, other) in [
        ("get", NEW_TITLE, NEW_BODY, OLD_BODY),
        ("history", OLD_TITLE, OLD_BODY, NEW_BODY),
    ] {
        let masked = command(&restored, &[action, id], &credentials);
        assert!(masked.contains(title) && masked.contains("********"));
        assert!(!masked.contains(body) && !masked.contains(other));
        let shown = command(&restored, &[action, id, "--reveal"], &credentials);
        assert!(shown.contains(title) && shown.contains(body) && !shown.contains(other));
        assert!(!shown.contains(key) && !shown.contains(pin) && !shown.contains(PASSWORD));
    }
    command(
        &restored,
        &["edit", id],
        &[PASSWORD, key, pin, "Final itinerary", "New stop"],
    );
    let history = command(&restored, &["history", id, "--reveal"], &credentials);
    assert_eq!(history.matches("revision  ").count(), 2);
    assert!(
        history.find(NEW_BODY).expect("second version")
            < history.find(OLD_BODY).expect("first version")
    );
    assert!(unchanged(&backup, &saved));
    check_private(&fs::read_to_string(log).expect("log"));
    assert!(!root.join("profile").exists());
}

#[test]
fn opening_needs_both_original_kit_fields_and_the_password() {
    let dir = tempfile::tempdir().expect("private directory");
    let root = dir.path();
    let vault = root.join("one");
    let password = SecretString::from(PASSWORD);
    let (_, kit) = LocalVaultV2::create_for_tests(&vault, &password).expect("vault");
    let (_, other) = LocalVaultV2::create_for_tests(&root.join("two"), &password).expect("other");
    let original = fs::read(&vault).expect("original");
    let key = kit.secret_key.to_text();
    let key = key.expose_secret();
    let pin = kit.pin.to_text();
    let other_key = other.secret_key.to_text();
    let other_key = other_key.expose_secret();
    let other_pin = other.pin.to_text();
    for lines in [
        &[PASSWORD, key][..],
        &[PASSWORD, key, "RP2-invalid"],
        &[PASSWORD, key, &other_pin],
        &[PASSWORD, other_key, &pin],
        &[PASSWORD, other_key, &other_pin],
        &[OLD_BODY, key, &pin],
    ] {
        run(local(root, &vault).arg("list"), lines, 1);
        for mut cmd in copies(root, "one", "copy") {
            run(&mut cmd, lines, 1);
        }
        assert_eq!(fs::read_dir(root).expect("entries").count(), 2);
    }
    run(
        local(root, &vault).arg("add"),
        &[PASSWORD, key, &pin, OLD_TITLE],
        1,
    );
    assert!(unchanged(&vault, &original));
    assert!(!root.join("profile").exists());
}

#[test]
fn copy_refuses_occupied_names_and_preserves_interrupted_creations() {
    let dir = tempfile::tempdir().expect("private directory");
    let root = dir.path();
    let password = SecretString::from(PASSWORD);
    let source = root.join("source");
    let (_, kit) = LocalVaultV2::create_for_tests(&source, &password).expect("vault");
    let key = kit.secret_key.to_text();
    let pin = kit.pin.to_text();
    let credentials = [PASSWORD, key.expose_secret(), &pin];
    let original = fs::read(&source).expect("original");
    let legacy = root.join("legacy");
    Vault::create_for_tests(&legacy, &password).expect("legacy");
    let v1 = fs::read(&legacy).expect("legacy file");
    for (from, to) in [
        ("source", "legacy"),
        ("source", "source"),
        ("legacy", "copy"),
    ] {
        for mut cmd in copies(root, from, to) {
            run(cmd.args(["--log-file", "log"]), &credentials, 1);
        }
    }
    assert_eq!(fs::read_dir(root).expect("entries").count(), 2);
    assert!(unchanged(&legacy, &v1));
    run(
        local(root, &legacy).args(["backup", "restore", "source", "--yes"]),
        &[],
        2,
    );

    fs::create_dir(root.join("copy-creating")).expect("pending destination");
    for mut cmd in copies(root, "source", "copy") {
        run(&mut cmd, &credentials, 1);
    }
    let pending = root.join("source-creating");
    fs::create_dir(&pending).expect("pending source");
    fs::write(pending.join("pending"), b"keep").expect("unfinished file");
    for mut cmd in copies(root, "source", "new") {
        run(&mut cmd, &credentials, 1);
    }
    let blocked = invoke(local(root, &source).arg("list"), &[], Stdio::piped());
    assert_eq!(blocked.status.code(), Some(1));
    assert!(blocked.stdout.is_empty(), "pending creation disclosed data");
    assert!(String::from_utf8_lossy(&blocked.stderr).contains("-creating"));
    assert!(root.join("copy-creating").is_dir());
    assert_eq!(
        fs::read(pending.join("pending")).expect("retained"),
        b"keep"
    );
    assert_eq!(fs::read_dir(root).expect("entries").count(), 4);
    assert!(unchanged(&source, &original));
}

#[test]
fn copy_checks_both_paths_before_creating_logs_or_reading_secrets() {
    let dir = tempfile::tempdir().expect("private directory");
    let root = dir.path();
    let password = SecretString::from(PASSWORD);
    let source = root.join("source");
    LocalVaultV2::create_for_tests(&source, &password).expect("vault");
    let original = fs::read(&source).expect("original");
    fs::create_dir_all(root.join("profile/vaults")).expect("account");
    for reserved in ["profile/vault.rspass", "profile/vaults/file"] {
        for mut cmd in copies(root, "source", reserved) {
            run(cmd.args(["--log-file", "log"]), &[], 2);
        }
        assert!(!root.join(reserved).exists());
    }
    for log in [
        "source",
        "copy",
        "./copy-creating",
        "source-journal",
        "copy-wal",
    ] {
        for mut cmd in copies(root, "source", "copy") {
            run(cmd.args(["--log-file", log]), &[], 2);
        }
    }
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink("../copy", root.join("profile/log")).expect("log link");
        for mut cmd in copies(root, "source", "copy") {
            run(cmd.args(["--log-file", "profile/log"]), &[], 2);
        }
    }
    assert_eq!(fs::read_dir(root).expect("entries").count(), 2);
    assert!(unchanged(&source, &original));
}

#[test]
fn failed_kit_output_prevents_publication() {
    let dir = tempfile::tempdir().expect("private directory");
    let root = dir.path();
    let vault = root.join("new");
    let check = |stdout| {
        let output = invoke(local(root, &vault).arg("init"), &[PASSWORD], stdout);
        assert_eq!(output.status.code(), Some(1));
        assert!(String::from_utf8_lossy(&output.stderr).contains("deliver kit"));
        assert_eq!(fs::read_dir(root).expect("entries").count(), 0);
    };
    let (reader, writer) = std::io::pipe().expect("output pipe");
    drop(reader);
    check(writer.into());
    #[cfg(unix)]
    check(super::flow::read_only_stdout());
}

#[test]
fn local_v2_refuses_implicit_account_paths_and_account_options() {
    let dir = tempfile::tempdir().expect("private directory");
    let root = dir.path();
    let vault = root.join("new");
    let group = root.join("profile/vaults");
    fs::create_dir_all(&group).expect("vault directory");
    run(
        client(root)
            .env("RS_PASS_VAULT", &vault)
            .args(["local-v2", "init"]),
        &[],
        2,
    );
    for reserved in [
        root.join("profile/vault.rspass"),
        group.join("notes.rspass"),
    ] {
        run(local(root, &reserved).arg("init"), &[], 2);
        assert!(!reserved.exists());
    }
    for args in [
        &["--secret-key-file", "key", "init"][..],
        &["--yubikey", "init"],
        &["--accept-rollback", "init"],
        &["sync"],
        &["history", "restore"],
    ] {
        run(local(root, &vault).args(args), &[], 2);
    }
    run(
        local(root, &vault)
            .env("RS_PASS_SECRET_KEY_FILE", "key")
            .arg("init"),
        &[],
        2,
    );
    run(
        local(root, &vault)
            .arg("--log-file")
            .arg(&vault)
            .arg("init"),
        &[],
        2,
    );
    assert!(!vault.exists());
}

#[test]
fn neither_profile_accepts_commands_for_the_other() {
    let dir = tempfile::tempdir().expect("private directory");
    let root = dir.path();
    let (v1, v2) = (root.join("legacy"), root.join("signed"));
    let password = SecretString::from(PASSWORD);
    let (_, kit) = Vault::create_for_tests(&v1, &password).expect("V1");
    LocalVaultV2::create_for_tests(&v2, &password).expect("V2");
    let bytes = |path: &Path| fs::read(path).expect("vault bytes");
    let (original, signed) = (bytes(&v1), bytes(&v2));
    for action in ["init", "list", "add"] {
        run(local(root, &v1).arg(action), &[], 1);
    }
    for args in [
        &["init"][..],
        &["list", "--accept-rollback"],
        &["unlock"],
        &["lock"],
        &["sync", "attach", "folder"],
        &["backup", "create", "copy"],
        &["backup", "restore", "legacy", "--yes"],
        &["account", "rekey", "--yes"],
        &["hotp", "item", "--consume"],
        &["hardware-key", "status"],
        &["debug", "report", "--output", "report"],
        &[
            "service",
            "read",
            "rs-pass://a/b/c",
            "--token-file",
            "token",
        ],
    ] {
        let mut cmd = client(root);
        cmd.arg("--vault")
            .arg(&v2)
            .args(["--log-file", "log"])
            .args(args);
        run(&mut cmd, &[], 1);
    }
    run(
        client(root)
            .arg("--vault")
            .arg(&v1)
            .args(["backup", "restore", "signed", "--yes"]),
        &[],
        1,
    );
    run(
        client(root)
            .arg("--vault")
            .arg(&v1)
            .args(["vault", "move", "item", "--to", "signed"]),
        &[],
        1,
    );
    run(
        client(root)
            .env("RS_PASS_VAULT", &v2)
            .args(["debug", "report", "--output", "report"]),
        &[],
        1,
    );
    run(
        local(root, &v2).arg("--log-file").arg(&v2).arg("list"),
        &[],
        2,
    );
    assert_eq!(fs::read_dir(root).expect("entries").count(), 2);
    assert!(bytes(&v1) == original && bytes(&v2) == signed);
    run(
        client(root).arg("--vault").arg(&v1).arg("list"),
        &[PASSWORD, kit.secret_key.to_text().expose_secret()],
        0,
    );
}
