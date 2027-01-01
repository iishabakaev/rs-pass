use std::process::{Command, Stdio};

use predicates::prelude::*;
use rs_pass_model::{Item, ItemId, ItemKind, Note, SecretText, Timestamp};

use crate::{PASSWORD, Vault};

const SECRET: &str = "hunter2-Secret!";

#[test]
fn init_prints_kit_and_writes_it_privately() {
    let dir = tempfile::TempDir::new().expect("temp dir");
    let path = dir.path().join("nested").join("vault.rspass");
    let kit = dir.path().join("kit.txt");
    let output = crate::bare()
        .args(["--password-stdin", "--no-keystore", "--vault"])
        .arg(&path)
        .args(["init", "--kit"])
        .arg(&kit)
        .write_stdin(format!("{PASSWORD}\n"))
        .assert()
        .success()
        .get_output()
        .clone();
    let printed = String::from_utf8(output.stdout).expect("utf-8");
    let secret_key = printed
        .split_whitespace()
        .find(|w| w.starts_with("RP1-"))
        .expect("Secret Key printed");
    assert!(
        std::fs::read_to_string(&kit)
            .expect("kit")
            .contains(secret_key)
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&kit).expect("kit").permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
    }
    crate::bare()
        .args(["--password-stdin", "--no-keystore", "--vault"])
        .arg(&path)
        .arg("list")
        .write_stdin(format!("{PASSWORD}\n{secret_key}\n"))
        .assert()
        .success();
}

/// Adds login "GitHub" (alice, password [`SECRET`], tag `dev`); returns the printed id.
fn add_github(vault: &Vault) -> String {
    let add = [
        "add",
        "login",
        "--title",
        "GitHub",
        "--username",
        "alice",
        "--url",
        "https://github.com",
        "--tag",
        "dev",
    ];
    vault.out(&add, &[SECRET])
}

#[test]
fn added_item_lists_and_shows_masked() {
    let vault = Vault::init();
    let id = add_github(&vault);
    assert_eq!(id.trim().len(), 36, "prints the new id");

    let list = vault.out(&["list"], &[]);
    assert!(list.contains("GitHub") && list.contains("alice"));
    let json: serde_json::Value =
        serde_json::from_str(&vault.out(&["list", "--json", "--tag", "dev"], &[])).expect("json");
    assert_eq!(json[0]["title"], "GitHub");
    assert_eq!(json[0]["type"], "login");

    assert_eq!(
        vault.out(&["get", "GitHub", "--field", "password"], &[]),
        format!("{SECRET}\n")
    );
    let shown = vault.out(&["get", "github"], &[]);
    assert!(
        shown.contains("********") && !shown.contains(SECRET),
        "masked by default"
    );
}

#[test]
fn edited_item_restores_from_history() {
    let vault = Vault::init();
    add_github(&vault);
    vault
        .cmd(
            &[
                "edit",
                "GitHub",
                "--username",
                "bob",
                "--secret",
                "password",
            ],
            &["changed-Pass9"],
        )
        .assert()
        .success();
    assert_eq!(
        vault.out(&["get", "GitHub", "--field", "username"], &[]),
        "bob\n"
    );
    assert_eq!(
        vault.out(&["get", "GitHub", "--field", "password"], &[]),
        "changed-Pass9\n"
    );

    let history = vault.out(&["history", "GitHub"], &[]);
    let revision = history
        .lines()
        .nth(1)
        .and_then(|row| row.split_whitespace().next())
        .expect("a revision under the header");
    vault
        .cmd(&["history", "restore", "GitHub", revision], &[])
        .assert()
        .success();
    assert_eq!(
        vault.out(&["get", "GitHub", "--field", "password"], &[]),
        format!("{SECRET}\n")
    );
}

#[test]
fn removed_item_restores_from_trash_until_purged() {
    let vault = Vault::init();
    add_github(&vault);
    vault.cmd(&["rm", "GitHub"], &[]).assert().success();
    assert!(!vault.out(&["list"], &[]).contains("GitHub"));
    assert!(vault.out(&["list", "--trash"], &[]).contains("GitHub"));
    vault.cmd(&["restore", "GitHub"], &[]).assert().success();
    assert!(vault.out(&["list"], &[]).contains("GitHub"));

    vault.cmd(&["rm", "GitHub"], &[]).assert().success();
    vault
        .cmd(&["purge", "GitHub", "--yes"], &[])
        .assert()
        .success();
    assert!(!vault.out(&["list", "--trash"], &[]).contains("GitHub"));
}

#[test]
fn generated_password_is_stored() {
    let vault = Vault::init();
    vault
        .cmd(&["add", "login", "--title", "Mail", "--generate"], &[])
        .assert()
        .success();
    let password = vault.out(&["get", "Mail", "--field", "password"], &[]);
    assert_eq!(password.trim().chars().count(), 20);
}

#[test]
fn duplicate_copies_fields_under_a_new_title() {
    let vault = Vault::init();
    vault
        .cmd(&["add", "login", "--title", "Mail", "--generate"], &[])
        .assert()
        .success();
    let id = vault.out(&["duplicate", "Mail"], &[]);
    assert_eq!(id.trim().len(), 36, "{id}");
    let original = vault.out(&["get", "Mail", "--field", "password"], &[]);
    let copy = vault.out(&["get", id.trim(), "--field", "password"], &[]);
    assert_eq!(copy, original);
    let title = vault.out(&["get", id.trim(), "--field", "title"], &[]);
    assert_eq!(title.trim(), "Copy of Mail");
    vault
        .cmd(&["duplicate", "Mail", "--title", " "], &[])
        .assert()
        .failure();
}

#[test]
fn ambiguous_title_lists_candidates() {
    let vault = Vault::init();
    for title in ["Bank one", "Bank two"] {
        vault
            .cmd(&["add", "note", "--title", title], &["body"])
            .assert()
            .success();
    }
    vault
        .cmd(&["get", "Bank"], &[])
        .assert()
        .code(1)
        .stderr(predicate::str::contains("Bank one").and(predicate::str::contains("Bank two")));
}

#[test]
fn wrong_password_fails_without_echoing_it() {
    let vault = Vault::init();
    let wrong = "not-the-password-123";
    let mut cmd = crate::bare();
    cmd.args(["--password-stdin", "--no-keystore", "--vault"])
        .arg(&vault.path)
        .arg("list")
        .write_stdin(format!("{wrong}\n{}\n", vault.secret_key))
        .assert()
        .code(1)
        .stderr(
            predicate::str::contains("wrong password").and(predicate::str::contains(wrong).not()),
        );
    assert_ne!(wrong, PASSWORD);
}

#[test]
fn purge_without_yes_is_a_usage_error() {
    let vault = Vault::init();
    vault
        .cmd(&["add", "note", "--title", "Old"], &["text"])
        .assert()
        .success();
    vault.cmd(&["rm", "Old"], &[]).assert().success();
    vault.cmd(&["purge", "Old"], &[]).assert().code(2);
}

#[test]
fn unknown_command_is_a_usage_error() {
    crate::bare().arg("frobnicate").assert().code(2);
}

#[test]
fn set_usage_error_hides_value() {
    let vault = Vault::init();
    vault
        .cmd(&["add", "note", "--title", "N", "--set", "hunter2"], &[])
        .assert()
        .code(2)
        .stderr(predicate::str::contains("--set expects FIELD=VALUE"))
        .stderr(predicate::str::contains("hunter2").not());
}

#[test]
fn error_messages_point_to_the_fix() {
    let vault = Vault::init();
    vault.out(&["add", "note", "--title", "Recipes"], &["soup"]);
    vault.out(&["add", "note", "--title", "Old"], &["x"]);
    vault.out(&["rm", "Old"], &[]);
    let fails = |args: &[&str], message: &str| {
        vault
            .cmd(args, &[])
            .assert()
            .code(1)
            .stderr(predicate::str::contains(message));
    };
    fails(
        &["vault", "move", "Recipes", "--to", "nothere"],
        "no vault \"nothere\" (`rs-pass vault list`)",
    );
    fails(
        &["history", "restore", "Recipes", "1.1"],
        "no revision 1.1 of item",
    );
    fails(&["get", "Old"], "\"Old\" is in trash");
    fails(&["rm", "Old"], "\"Old\" is in trash");
    fails(&["restore", "Recipes"], "\"Recipes\" is not in trash");
    fails(
        &["purge", "Recipes", "--yes"],
        "\"Recipes\" is not in trash",
    );
    fails(&["get", "Nothing"], "no item matches \"Nothing\"");
    fails(&["sync"], "run `rs-pass sync attach <folder>`");
    let data = vault.dir.path();
    crate::bare()
        .env("RS_PASS_DATA_DIR", data)
        .current_dir(data)
        .args(["--password-stdin", "--no-keystore", "--vault", "my.vault"])
        .arg("list")
        .write_stdin(format!("{PASSWORD}\n{}\n", vault.secret_key))
        .assert()
        .code(1)
        .stderr(predicate::str::contains(format!(
            "no vault file at my.vault and no vault named \"my.vault\" in {} (`rs-pass vault list`)",
            data.display()
        )));

    vault.out(&["edit", "Recipes", "--favorite", "yes"], &[]);
    assert!(vault.out(&["list", "--favorite"], &[]).contains("Recipes"));
    vault
        .cmd(&["edit", "Recipes", "--favorite", "maybe"], &[])
        .assert()
        .code(2);
}

#[test]
fn settings_round_trip_through_the_vault() {
    let vault = Vault::init();
    assert!(
        vault
            .out(&["settings", "get"], &[])
            .contains("clipboard-clear 30")
    );
    vault
        .cmd(&["settings", "set", "clipboard-clear", "12"], &[])
        .assert()
        .success();
    assert_eq!(
        vault.out(&["settings", "get", "clipboard-clear"], &[]),
        "12\n"
    );
}

#[test]
fn second_vault_of_the_account_by_name() {
    let data = tempfile::TempDir::new().expect("temp dir");
    let personal = data.path().join("vault.rspass");
    let (_, kit) =
        rs_pass_vault::Vault::create_for_tests(&personal, &secrecy::SecretString::from(PASSWORD))
            .expect("vault");
    let key = secrecy::ExposeSecret::expose_secret(&kit.secret_key.to_text()).to_owned();
    let run = |args: &[&str], lines: &[&str]| {
        let mut stdin = format!("{PASSWORD}\n{key}\n");
        for l in lines {
            stdin.push_str(l);
            stdin.push('\n');
        }
        crate::bare()
            .env("RS_PASS_DATA_DIR", data.path())
            .args(["--password-stdin", "--no-keystore"])
            .args(args)
            .write_stdin(stdin)
            .assert()
            .success()
            .get_output()
            .stdout
            .clone()
    };
    run(&["vault", "create", "--name", "Work"], &[]);
    run(
        &["--vault", "work", "add", "login", "--title", "Jira"],
        &["pw"],
    );
    let listed = String::from_utf8(run(&["vault", "list"], &[])).expect("utf-8");
    assert!(
        listed
            .lines()
            .next()
            .is_some_and(|l| l.starts_with('*') && l.ends_with("Personal")),
        "{listed}"
    );
    assert!(listed.contains("Work"));
    let work = String::from_utf8(run(&["--vault", "Work", "list"], &[])).expect("utf-8");
    assert!(work.contains("Jira"));
    let mine = String::from_utf8(run(&["list"], &[])).expect("utf-8");
    assert!(!mine.contains("Jira"));
}

#[test]
fn vault_delete_removes_a_further_vault_never_the_personal_one() {
    let data = tempfile::TempDir::new().expect("temp dir");
    let personal = data.path().join("vault.rspass");
    let (_, kit) =
        rs_pass_vault::Vault::create_for_tests(&personal, &secrecy::SecretString::from(PASSWORD))
            .expect("vault");
    let key = secrecy::ExposeSecret::expose_secret(&kit.secret_key.to_text()).to_owned();
    let cmd = |args: &[&str]| {
        let mut cmd = crate::bare();
        cmd.env("RS_PASS_DATA_DIR", data.path())
            .args(["--password-stdin", "--no-keystore"])
            .args(args)
            .write_stdin(format!("{PASSWORD}\n{key}\n"));
        cmd
    };
    cmd(&["vault", "create", "--name", "Work"])
        .assert()
        .success();
    cmd(&["--vault", "work", "vault", "delete"])
        .assert()
        .failure()
        .stderr(predicate::str::contains("--yes"));
    cmd(&["--vault", "work", "vault", "delete", "--yes"])
        .assert()
        .success();
    let listed = cmd(&["vault", "list"])
        .assert()
        .success()
        .get_output()
        .clone();
    let listed = String::from_utf8(listed.stdout).expect("utf-8");
    assert!(!listed.contains("Work"), "{listed}");
    cmd(&["vault", "delete", "--yes"])
        .assert()
        .failure()
        .stderr(predicate::str::contains("personal vault"));
    assert!(personal.exists());
}

#[test]
fn url_rules_per_url_and_the_device_default() {
    let vault = Vault::init();
    vault
        .cmd(
            &[
                "add",
                "login",
                "--title",
                "Shop",
                "--url",
                "https://shop.test/account::starts-with",
                "--url",
                "shop.test",
                "--url",
                "androidapp://test.shop::exact",
            ],
            &[SECRET],
        )
        .assert()
        .success();
    assert_eq!(
        vault.out(&["get", "Shop", "--field", "urls"], &[]),
        "https://shop.test/account::starts-with, shop.test, androidapp://test.shop::exact\n"
    );
    vault
        .cmd(&["settings", "set", "default-url-rule", "host"], &[])
        .assert()
        .success();
    assert_eq!(
        vault.out(&["settings", "get", "default-url-rule"], &[]),
        "host\n"
    );
    vault
        .cmd(
            &[
                "edit",
                "Shop",
                "--url",
                "a.shop.test",
                "--url",
                "b.shop.test::never",
            ],
            &[],
        )
        .assert()
        .success();
    assert_eq!(
        vault.out(&["get", "Shop", "--field", "urls"], &[]),
        "a.shop.test::host, b.shop.test::never\n"
    );
    vault
        .cmd(&["settings", "set", "default-url-rule", "sometimes"], &[])
        .assert()
        .failure();
}

#[test]
fn get_by_page_url_takes_the_tightest_match() {
    let vault = Vault::init();
    for (title, url) in [
        ("Shop", "shop.test"),
        ("Shop admin", "https://shop.test/admin::starts-with"),
        ("Hidden", "shop.test::never"),
    ] {
        vault
            .cmd(&["add", "login", "--title", title, "--url", url], &[SECRET])
            .assert()
            .success();
    }
    let title = |url: &str| vault.out(&["get", url, "--field", "title"], &[]);
    assert_eq!(title("https://shop.test/admin/users"), "Shop admin\n");
    assert_eq!(title("https://www.shop.test/cart"), "Shop\n");
    // A URL without a scheme reads as https: never filled into a plain-http page.
    vault
        .cmd(&["get", "http://shop.test/", "--field", "title"], &[])
        .assert()
        .failure();
    vault
        .cmd(&["get", "https://other.test/", "--field", "title"], &[])
        .assert()
        .failure();
}

/// With a key file no Secret Key line is read: the next stdin line is the export password.
#[test]
fn secret_key_file_fixes_stdin_order() {
    let vault = Vault::init();
    let key = vault.dir.path().join("key.txt");
    std::fs::write(&key, format!("{}\n", vault.secret_key)).expect("key file");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o600)).expect("chmod");
    }
    let export = |name: &str| {
        let mut cmd = crate::bare();
        cmd.args(["--password-stdin", "--no-keystore", "--secret-key-file"])
            .arg(&key)
            .arg("--vault")
            .arg(&vault.path)
            .arg("export")
            .arg(vault.dir.path().join(name))
            .write_stdin(format!("{PASSWORD}\nexport-pw-4f9a-quartz\n"));
        cmd
    };
    export("out.rspass").assert().success();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o644)).expect("chmod");
        export("other.rspass")
            .assert()
            .code(1)
            .stderr(predicate::str::contains("readable by others"));
    }
}

/// `rs-pass list | head -1`: the reader leaving early is not an error.
#[test]
fn closed_stdout_is_not_an_error() {
    let vault = Vault::init();
    vault.out(&["add", "note", "--title", "Recipes"], &[]);
    let output = run_with_stdout(&vault, &["list"], None, Stdio::piped());
    assert_eq!(
        String::from_utf8_lossy(&output.stderr),
        "",
        "nothing on stderr"
    );
    assert!(output.status.success(), "{:?}", output.status);
}

#[cfg(unix)]
pub(super) fn read_only_stdout() -> Stdio {
    let file = tempfile::NamedTempFile::new().expect("stdout fixture");
    Stdio::from(std::fs::File::open(file.path()).expect("read-only stdout"))
}

fn run_with_stdout(
    vault: &Vault,
    args: &[&str],
    kit: Option<&std::path::Path>,
    stdout: Stdio,
) -> std::process::Output {
    let mut command = Command::new(env!("CARGO_BIN_EXE_rs-pass"));
    command
        .env_remove("RS_PASS_SESSION")
        .env_remove("RS_PASS_SECRET_KEY_FILE")
        .env("RS_PASS_DATA_DIR", vault.dir.path().join("data"))
        .args(["--password-stdin", "--no-keystore", "--vault"])
        .arg(&vault.path)
        .args(args);
    if let Some(path) = kit {
        command.arg("--kit").arg(path);
    }
    run_with_credentials(&mut command, vault, stdout)
}

pub(super) fn run_with_credentials(
    command: &mut Command,
    vault: &Vault,
    stdout: Stdio,
) -> std::process::Output {
    use std::io::Write as _;

    let mut child = command
        .stdin(Stdio::piped())
        .stdout(stdout)
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn");
    // Close the reader (if piped) before the child gets its credentials.
    drop(child.stdout.take());
    child
        .stdin
        .take()
        .expect("stdin")
        .write_all(format!("{PASSWORD}\n{}\n", vault.secret_key).as_bytes())
        .expect("write stdin");
    let output = child.wait_with_output().expect("wait");
    assert!(!String::from_utf8_lossy(&output.stderr).contains("RP1-"));
    output
}

fn read_kit(path: &std::path::Path) -> String {
    kit_key(&std::fs::read_to_string(path).expect("kit"))
}

fn kit_key(text: &str) -> String {
    text.split_whitespace()
        .find(|word| word.starts_with("RP1-"))
        .expect("Secret Key")
        .to_owned()
}

#[test]
fn closed_stdout_rekey_requires_delivery_and_locks_after_success() {
    rekey_requires_delivery(Stdio::piped);
}

#[cfg(unix)]
#[test]
fn read_only_stdout_rekey_requires_delivery() {
    rekey_requires_delivery(read_only_stdout);
}

fn rekey_requires_delivery(stdout: fn() -> Stdio) {
    let mut vault = Vault::init();
    vault.out(&["add", "note", "--title", "Recipes"], &[]);
    let args = ["account", "rekey", "--yes"];
    let get = ["get", "Recipes", "--field", "title"];
    let file = vault.dir.path().join("kit.txt");
    for path in [None, Some(vault.dir.path().join("missing/kit.txt"))] {
        let output = run_with_stdout(&vault, &args, path.as_deref(), stdout());
        assert_eq!(output.status.code(), Some(1));
        assert_eq!(vault.out(&get, &[]), "Recipes\n");
    }

    #[cfg(unix)]
    let socket = {
        let output = vault
            .cmd(&["unlock", "--timeout", "1m"], &[])
            .env_remove("RS_PASS_SESSION")
            .env("RS_PASS_DATA_DIR", vault.dir.path().join("data"))
            .assert()
            .success()
            .get_output()
            .clone();
        let stdout = String::from_utf8(output.stdout).expect("session");
        std::path::PathBuf::from(stdout.split('\'').nth(1).expect("socket"))
    };
    let output = run_with_stdout(&vault, &args, Some(&file), stdout());
    #[cfg(unix)]
    assert!(!socket.exists(), "rekey must close the unlock session");
    assert!(output.status.success());
    vault.cmd(&["list"], &[]).assert().failure();
    vault.secret_key = read_kit(&file);
    assert_eq!(vault.out(&get, &[]), "Recipes\n");
}

#[test]
fn closed_stdout_init_requires_delivery() {
    init_requires_delivery(Stdio::piped);
}

#[cfg(unix)]
#[test]
fn read_only_stdout_init_requires_delivery() {
    init_requires_delivery(read_only_stdout);
}

fn empty_vault() -> Vault {
    let dir = tempfile::TempDir::new().expect("temp dir");
    Vault {
        path: dir.path().join("vault.rspass"),
        dir,
        secret_key: String::new(),
    }
}

fn init_requires_delivery(stdout: fn() -> Stdio) {
    let mut vault = empty_vault();
    let file = vault.dir.path().join("kit.txt");
    assert_eq!(
        run_with_stdout(&vault, &["init"], None, stdout())
            .status
            .code(),
        Some(1)
    );
    assert!(!vault.path.exists());
    assert!(
        run_with_stdout(&vault, &["init"], Some(&file), stdout())
            .status
            .success()
    );
    vault.secret_key = read_kit(&file);
    vault.out(&["list"], &[]);
}

#[test]
fn printed_kit_keeps_access_when_the_requested_file_fails() {
    let mut vault = empty_vault();
    let file = vault.dir.path().join("missing/kit.txt");
    let run = |vault: &Vault, args: &[&str], code| {
        let output = vault
            .cmd(args, &[])
            .env_remove("RS_PASS_SESSION")
            .env_remove("RS_PASS_SECRET_KEY_FILE")
            .env("RS_PASS_DATA_DIR", vault.dir.path().join("data"))
            .arg("--kit")
            .arg(&file)
            .output()
            .expect("run CLI");
        assert_eq!(output.status.code(), Some(code));
        assert!(!file.exists());
        let message = String::from_utf8_lossy(&output.stderr);
        assert!(message.contains("copy the Emergency Kit above"));
        assert!(!message.contains("RP1-"));
        kit_key(&String::from_utf8_lossy(&output.stdout))
    };
    vault.secret_key = run(&vault, &["init"], 1);
    vault.out(&["add", "note", "--title", "Recipes"], &[]);
    let new_key = run(&vault, &["account", "rekey", "--yes"], 0);
    vault.cmd(&["list"], &[]).assert().failure();
    vault.secret_key = new_key;
    assert_eq!(
        vault.out(&["get", "Recipes", "--field", "title"], &[]),
        "Recipes\n"
    );
}

const DAY_MS: i64 = 24 * 60 * 60 * 1000;

/// Imports notes trashed `days` ago through the library (the CLI has no clock to move);
/// `push`: also to the attached folder, without the CLI's auto-purge.
pub(crate) fn import_trashed(vault: &Vault, items: &[(&str, i64)], push: bool) {
    let key = rs_pass_crypto::SecretKey::parse(&vault.secret_key).expect("Secret Key");
    let mut lib =
        rs_pass_vault::Vault::unlock(&vault.path, &secrecy::SecretString::from(PASSWORD), &key)
            .expect("unlock");
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("clock")
        .as_millis();
    let now = i64::try_from(now).expect("ms");
    let notes = items
        .iter()
        .map(|(title, days)| Item {
            id: ItemId::new_random(),
            vault_id: lib.id(),
            title: (*title).into(),
            tags: Vec::new(),
            favorite: false,
            notes: None,
            custom: Vec::new(),
            created: Timestamp(now - 40 * DAY_MS),
            modified: Timestamp(now - 40 * DAY_MS),
            deleted_at: Some(Timestamp(now - days * DAY_MS)),
            attachments: rs_pass_model::Attachments::default(),
            kind: ItemKind::Note(Note {
                body: SecretText::from((*title).to_owned()),
            }),
        })
        .collect();
    lib.import(notes).expect("import");
    if push {
        lib.sync_now().expect("sync");
    }
}

#[test]
fn unlock_purges_trash_older_than_30_days_in_a_vault_that_syncs_nowhere() {
    let vault = Vault::init();
    import_trashed(&vault, &[("Expired", 31), ("Recent", 1)], false);
    let trash = vault.out(&["list", "--trash"], &[]);
    assert!(trash.contains("Recent"), "{trash}");
    assert!(!trash.contains("Expired"), "{trash}");
}

#[test]
fn an_attached_vault_purges_expired_trash_after_a_sync_not_on_unlock() {
    let vault = Vault::init();
    let folder = vault.dir.path().join("shared");
    vault.out(&["sync", "attach", folder.to_str().expect("utf-8")], &[]);
    import_trashed(&vault, &[("Expired", 31)], false);
    assert!(vault.out(&["list", "--trash"], &[]).contains("Expired"));
    vault
        .cmd(&["sync"], &[])
        .assert()
        .success()
        .stderr(predicate::str::contains("purged 1 item(s)"));
    assert!(!vault.out(&["list", "--trash"], &[]).contains("Expired"));
}

#[test]
fn a_restore_synced_in_first_keeps_an_expired_item() {
    let a = Vault::init();
    let folder = a.dir.path().join("shared");
    let folder_arg = folder.to_str().expect("utf-8");
    a.out(&["sync", "attach", folder_arg], &[]);
    import_trashed(&a, &[("Expired", 31)], true);
    let b = Vault {
        dir: tempfile::TempDir::new().expect("temp dir"),
        path: a.dir.path().join("b.rspass"),
        secret_key: a.secret_key.clone(),
    };
    crate::bare()
        .args(["--password-stdin", "--no-keystore", "--vault"])
        .arg(&b.path)
        .args(["sync", "join", folder_arg])
        .write_stdin(format!("{PASSWORD}\n{}\n", b.secret_key))
        .assert()
        .success();
    b.cmd(&["restore", "Expired"], &[]).assert().success();
    b.out(&["sync"], &[]);
    a.out(&["sync"], &[]);
    let active = a.out(&["list"], &[]);
    assert!(active.contains("Expired"), "{active}");
}
