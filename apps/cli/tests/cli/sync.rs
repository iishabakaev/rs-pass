//! `rs-pass sync`: attach, join, two-way sync, devices.

use crate::{PASSWORD, Vault, bare};

mod recovery;
mod usage;

#[test]
fn two_devices_sync_through_a_folder() {
    let a = Vault::init();
    let folder = a.dir.path().join("shared");
    let folder_arg = folder.to_str().expect("utf-8 path");
    a.out(
        &["add", "login", "--title", "Mail", "--username", "alice"],
        &["pw-1"],
    );
    let attached = a.out(&["sync", "attach", folder_arg], &[]);
    assert!(attached.starts_with("pushed 1 pulled 0"), "{attached}");

    let b_path = a.dir.path().join("b.rspass");
    bare()
        .args(["--password-stdin", "--no-keystore", "--vault"])
        .arg(&b_path)
        .args(["sync", "join", folder_arg])
        .write_stdin(format!("{PASSWORD}\n{}\n", a.secret_key))
        .assert()
        .success();
    let b = Vault {
        dir: tempfile::TempDir::new().expect("temp dir"),
        path: b_path,
        secret_key: a.secret_key.clone(),
    };
    assert!(b.out(&["list"], &[]).contains("Mail"));

    b.out(
        &["add", "login", "--title", "Bank", "--username", "bob"],
        &["pw-2"],
    );
    assert!(b.out(&["sync"], &[]).starts_with("pushed 1 pulled 0"));
    assert!(
        a.out(&["sync", "now"], &[])
            .starts_with("pushed 0 pulled 1")
    );
    assert!(a.out(&["list"], &[]).contains("Bank"));

    let devices = a.out(&["sync", "devices"], &[]);
    assert_eq!(devices.lines().count(), 2);
    assert_eq!(devices.lines().filter(|l| l.starts_with('*')).count(), 1);
    assert!(a.out(&["sync", "status"], &[]).contains(folder_arg));

    let b_id = b
        .out(&["sync", "devices"], &[])
        .lines()
        .find(|l| l.starts_with('*'))
        .and_then(|l| l.split_whitespace().nth(1))
        .expect("current device")
        .to_owned();
    a.out(&["sync", "revoke", &b_id[..8]], &[]);
    assert!(
        a.out(&["sync", "devices"], &[])
            .lines()
            .any(|l| l.starts_with('x'))
    );
    b.cmd(&["sync"], &[]).assert().failure();
}

#[test]
fn devices_json() {
    let vault = Vault::init();
    let json = |args: &[&str]| -> serde_json::Value {
        serde_json::from_str(&vault.out(args, &[])).expect("json")
    };
    let status = json(&["sync", "status", "--json"]);
    assert_eq!(status["transport"], serde_json::Value::Null);

    let folder = vault.dir.path().join("shared");
    let folder_arg = folder.to_str().expect("utf-8 path");
    vault.out(&["sync", "attach", folder_arg], &[]);
    let status = json(&["sync", "status", "--json"]);
    assert_eq!(status["transport"]["kind"], "folder");
    assert_eq!(status["transport"]["folder"], folder_arg);
    assert_eq!(status["devices"], 1);

    let devices = json(&["sync", "devices", "--json"]);
    let text = vault.out(&["sync", "devices"], &[]);
    let id = devices[0]["id"].as_str().expect("id");
    assert!(text.contains(id), "{text}");
    assert_eq!(devices[0]["current"], true);
    assert_eq!(devices[0]["revoked"], false);
    assert!(devices[0]["added_ms"].is_i64());
}

#[test]
fn sync_without_attach_fails() {
    let a = Vault::init();
    a.cmd(&["sync"], &[]).assert().failure();
}

/// In-process sync server on a temp SQLite file; returns its URL.
pub(super) fn spawn_server(database: &std::path::Path) -> String {
    spawn_server_with(rs_pass_server::Config {
        database_url: database.display().to_string(),
        ..rs_pass_server::Config::default()
    })
}

fn spawn_server_with(config: rs_pass_server::Config) -> String {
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

#[test]
fn two_devices_sync_through_a_server() {
    let a = Vault::init();
    let server = spawn_server(&a.dir.path().join("server.db"));
    a.out(&["add", "login", "--title", "Mail"], &["pw-1"]);
    let attached = a.out(&["sync", "attach", "--server", &server], &[]);
    assert!(attached.starts_with("pushed 1 pulled 0"), "{attached}");
    let status = a.out(&["sync", "status"], &[]);
    assert!(status.contains(&format!("server {server}")), "{status}");
    let vault_id = status
        .lines()
        .find_map(|l| l.strip_prefix("vault "))
        .expect("vault id")
        .to_owned();

    let b_path = a.dir.path().join("b.rspass");
    bare()
        .args(["--password-stdin", "--no-keystore", "--vault"])
        .arg(&b_path)
        .args(["sync", "join", "--server", &server, "--vault-id", &vault_id])
        .write_stdin(format!("{PASSWORD}\n{}\n", a.secret_key))
        .assert()
        .success();
    let b = Vault {
        dir: tempfile::TempDir::new().expect("temp dir"),
        path: b_path,
        secret_key: a.secret_key.clone(),
    };
    assert!(b.out(&["list"], &[]).contains("Mail"));
    b.out(&["add", "login", "--title", "Bank"], &["pw-2"]);
    assert!(b.out(&["sync"], &[]).starts_with("pushed 1 pulled 0"));
    assert!(a.out(&["sync"], &[]).starts_with("pushed 0 pulled 1"));
    assert!(a.out(&["list"], &[]).contains("Bank"));

    let folder = a.dir.path().join("shared");
    let folder_arg = folder.to_str().expect("utf-8 path");
    let moved = a.out(&["sync", "attach", folder_arg], &[]);
    a.out(&["sync", "detach", "--transport", "server"], &[]);
    assert!(moved.starts_with("pushed "), "{moved}");
    assert!(a.out(&["sync", "status"], &[]).contains(folder_arg));
}

#[test]
fn server_checkpoint_bootstraps_cli_join_and_reads_the_tail() {
    let a = Vault::init();
    let server = spawn_server(&a.dir.path().join("checkpoint-server.db"));
    a.out(&["add", "login", "--title", "Covered"], &["pw"]);
    a.out(&["edit", "Covered", "--username", "latest"], &[]);
    a.out(&["sync", "attach", "--server", &server], &[]);
    let status = a.out(&["sync", "status"], &[]);
    let vault_id = status
        .lines()
        .find_map(|s| s.strip_prefix("vault "))
        .expect("vault id");
    assert!(
        a.out(&["sync", "compact"], &[])
            .contains("Sync checkpoint published.")
    );
    a.out(&["add", "login", "--title", "Tail"], &["pw"]);
    a.out(&["sync"], &[]);

    let b_path = a.dir.path().join("checkpoint-join.rspass");
    bare()
        .args(["--password-stdin", "--no-keystore", "--vault"])
        .arg(&b_path)
        .args(["sync", "join", "--server", &server, "--vault-id", vault_id])
        .write_stdin(format!("{PASSWORD}\n{}\n", a.secret_key))
        .assert()
        .success();
    let b = Vault {
        dir: tempfile::TempDir::new().expect("temp dir"),
        path: b_path,
        secret_key: a.secret_key.clone(),
    };
    let items = b.out(&["list"], &[]);
    assert!(items.contains("Covered") && items.contains("Tail"));
    let history: Vec<serde_json::Value> =
        serde_json::from_str(&b.out(&["history", "Covered", "--json"], &[])).expect("history");
    assert_eq!(history, [] as [serde_json::Value; 0]);
}

#[test]
fn server_checkpoint_pruning_reclaims_quota_and_keeps_the_join_after_rotation() {
    let owner = Vault::init();
    let server = if let Ok(database_url) = std::env::var("RS_PASS_RETENTION_TEST_POSTGRES") {
        spawn_server_with(rs_pass_server::Config {
            database_url,
            ..rs_pass_server::Config::default()
        })
    } else {
        spawn_server(&owner.dir.path().join("reclamation.sqlite"))
    };
    owner.out(&["add", "login", "--title", "Covered"], &["pw"]);
    owner.out(&["sync", "attach", "--server", &server], &[]);
    let status = owner.out(&["sync", "status"], &[]);
    let id = status
        .lines()
        .find_map(|s| s.strip_prefix("vault "))
        .expect("vault id");
    let join = |name: &str| {
        let path = owner.dir.path().join(name);
        bare()
            .args(["--password-stdin", "--no-keystore", "--vault"])
            .arg(&path)
            .args(["sync", "join", "--server", &server, "--vault-id", id])
            .write_stdin(format!("{PASSWORD}\n{}\n", owner.secret_key))
            .assert()
            .success();
        Vault {
            dir: tempfile::TempDir::new().expect("temporary account"),
            path,
            secret_key: owner.secret_key.clone(),
        }
    };
    let peer = join("peer.rspass");
    for n in 0..18 {
        owner.out(
            &["edit", "Covered", "--username", &format!("revision {n}")],
            &[],
        );
    }
    owner.out(&["sync", "compact"], &[]);
    let usage = || {
        let json: serde_json::Value =
            serde_json::from_str(&owner.out(&["sync", "usage", "--json"], &[])).expect("usage");
        json["stored_bytes"].as_u64().expect("stored bytes")
    };
    owner.cmd(&["sync", "prune"], &[]).assert().failure();
    peer.out(&["sync"], &[]);
    peer.out(&["sync"], &[]);
    let before = usage();
    assert!(
        owner
            .out(&["sync", "prune"], &[])
            .contains("prefix reclaimed")
    );
    assert!(usage() < before);
    owner.out(&["edit", "Covered", "--username", "after pruning"], &[]);
    owner.out(&["sync"], &[]);
    let devices: serde_json::Value =
        serde_json::from_str(&peer.out(&["sync", "devices", "--json"], &[])).expect("devices");
    let peer = devices
        .as_array()
        .expect("list")
        .iter()
        .find(|d| d["current"] == true)
        .and_then(|d| d["id"].as_str())
        .expect("peer");
    owner.out(&["sync", "revoke", peer], &[]);
    let fresh = join("after-key-rotation.rspass");
    assert!(
        fresh
            .out(&["get", "Covered", "--field", "username"], &[])
            .contains("after pruning")
    );
}

#[test]
fn owner_creates_lists_and_removes_a_service_account() {
    let a = Vault::init();
    let server = spawn_server(&a.dir.path().join("server.db"));
    a.out(&["add", "login", "--title", "DB"], &["s3cret"]);
    a.out(&["sync", "attach", "--server", &server], &[]);
    let token_file = a.dir.path().join("ci.token");
    let token_arg = token_file.to_str().expect("utf-8 path");
    a.out(
        &[
            "vault",
            "service-account",
            "create",
            "--name",
            "ci",
            "--token-file",
            token_arg,
        ],
        &[],
    );
    assert!(
        a.out(&["vault", "service-account", "list"], &[])
            .contains("ci")
    );
    let token = std::fs::read_to_string(&token_file).expect("token");
    let account = rs_pass_vault::ServiceAccount::parse(&token).expect("token parses");
    let cache = account
        .open(account.vaults()[0], &a.dir.path().join("state"))
        .expect("service account reads");
    assert_eq!(
        cache.list(rs_pass_vault::Scope::All).expect("list").len(),
        1
    );
    let audit = a.out(&["vault", "audit", "--since", "2000-01-01"], &[]);
    assert!(
        audit.contains("service account ci") && audit.contains("DB"),
        "{audit}"
    );
    a.out(&["vault", "service-account", "remove", "ci"], &[]);
    assert!(
        a.out(&["vault", "service-account", "list"], &[])
            .contains("removed")
    );
    assert!(
        account
            .open(account.vaults()[0], &a.dir.path().join("state2"))
            .is_err()
    );
}

#[test]
fn irreversible_commands_need_yes() {
    let a = Vault::init();
    let server = spawn_server(&a.dir.path().join("server.db"));
    a.out(&["sync", "attach", "--server", &server], &[]);
    let detach = ["sync", "detach", "--delete-from-server"];
    a.cmd(&detach, &[])
        .assert()
        .code(2)
        .stderr(predicates::str::contains(
            "sync detach --delete-from-server needs --yes with --password-stdin",
        ));
    assert!(a.out(&["sync", "status"], &[]).contains(&server));
    a.out(&[&detach[..], &["--yes"]].concat(), &[]);
    assert!(a.out(&["sync", "status"], &[]).contains("not attached"));
}

#[test]
fn backup_restore_takes_later_changes_back_from_the_folder() {
    let a = Vault::init();
    let folder = a.dir.path().join("shared");
    let folder_arg = folder.to_str().expect("utf-8 path");
    a.out(&["add", "login", "--title", "Before"], &["pw-1"]);
    a.out(&["sync", "attach", folder_arg], &[]);
    let copy = a.dir.path().join("backup.rspass");
    let copy_arg = copy.to_str().expect("utf-8 path");
    a.cmd(&["backup", "create", copy_arg], &[])
        .assert()
        .success();
    a.out(&["add", "login", "--title", "After"], &["pw-2"]);
    a.out(&["sync"], &[]);
    a.cmd(&["backup", "restore", copy_arg], &[])
        .assert()
        .code(2)
        .stderr(predicates::str::contains("needs --yes"));
    a.cmd(&["backup", "restore", copy_arg, "--yes"], &[])
        .assert()
        .success()
        .stdout("")
        .stderr(predicates::str::contains("restored locally"))
        .stderr(predicates::str::contains("pushed "))
        .stderr(predicates::str::contains("own history checked"));
    let list = a.out(&["list"], &[]);
    assert!(list.contains("Before") && list.contains("After"), "{list}");
}

/// `rs-pass` on the account in `data` (its personal vault and `vaults/`), master password and
/// Secret Key on stdin.
fn account(data: &std::path::Path, key: &str, args: &[&str]) -> assert_cmd::assert::Assert {
    bare()
        .env("RS_PASS_DATA_DIR", data)
        .args(["--password-stdin", "--no-keystore"])
        .args(args)
        .write_stdin(format!("{PASSWORD}\n{key}\n"))
        .assert()
}

fn stdout(assert: assert_cmd::assert::Assert) -> String {
    String::from_utf8(assert.success().get_output().stdout.clone()).expect("utf-8 stdout")
}

#[test]
fn every_vault_of_the_account_attaches_and_syncs_with_all() {
    let a = Vault::init();
    let (data, key) = (a.dir.path(), a.secret_key.as_str());
    let folder = a.dir.path().join("shared");
    let folder_arg = folder.to_str().expect("utf-8 path");
    let work = stdout(account(data, key, &["vault", "create", "--name", "Work"]));
    let work = work.trim();
    account(
        data,
        key,
        &["--vault", "Work", "add", "note", "--title", "Wiki"],
    )
    .success();
    account(data, key, &["sync", "--all"]).failure();

    let attached = stdout(account(data, key, &["sync", "attach", folder_arg, "--all"]));
    assert_eq!(attached.matches("vault ").count(), 2, "{attached}");
    let status = stdout(account(data, key, &["sync", "status", "--all"]));
    assert_eq!(
        status.matches(&format!("folder {folder_arg}")).count(),
        2,
        "{status}"
    );
    assert!(status.contains(&format!("vault {work} Work")), "{status}");
    let again = account(data, key, &["sync", "attach", folder_arg, "--all"]).success();
    let skipped = String::from_utf8(again.get_output().stderr.clone()).expect("utf-8");
    assert!(skipped.contains("skipped Work: already syncs"), "{skipped}");
    account(data, key, &["sync", "devices", "--all"]).code(2);

    // Device B: the folder holds two vaults, so join names one, then adds the other.
    let b = tempfile::TempDir::new().expect("temp dir");
    account(b.path(), key, &["sync", "join", folder_arg]).failure();
    let personal = status
        .lines()
        .find_map(|l| l.strip_prefix("vault "))
        .and_then(|l| l.split_whitespace().next())
        .expect("personal vault id")
        .to_owned();
    let sub = |id: &str| folder.join(id).to_str().expect("utf-8 path").to_owned();
    account(b.path(), key, &["sync", "join", &sub(&personal)]).success();
    account(b.path(), key, &["vault", "join", &sub(work)]).success();
    account(
        b.path(),
        key,
        &["--vault", work, "add", "note", "--title", "Runbook"],
    )
    .success();
    let pushed = stdout(account(b.path(), key, &["sync", "--all"]));
    assert!(pushed.contains("pushed 1"), "{pushed}");

    let pulled = stdout(account(data, key, &["sync", "--all"]));
    assert!(pulled.contains("pulled 1"), "{pulled}");
    let listed = stdout(account(data, key, &["--vault", "Work", "list"]));
    assert!(listed.contains("Runbook"), "{listed}");
    third_device_joins_every_vault(folder_arg, key, work);
}

fn stderr(assert: assert_cmd::assert::Assert) -> String {
    String::from_utf8(assert.success().get_output().stderr.clone()).expect("utf-8")
}

/// A new device joins every vault of the folder in one step (it sees `work`'s items); again:
/// nothing new.
fn third_device_joins_every_vault(folder_arg: &str, key: &str, work: &str) {
    let c = tempfile::TempDir::new().expect("temp dir");
    let joined = stderr(account(
        c.path(),
        key,
        &["sync", "join", "--all", folder_arg],
    ));
    assert_eq!(joined.matches("joined vault ").count(), 2, "{joined}");
    let listed = stdout(account(c.path(), key, &["--vault", work, "list"]));
    assert!(listed.contains("Runbook"), "{listed}");
    let again = stderr(account(
        c.path(),
        key,
        &["sync", "join", "--all", folder_arg],
    ));
    assert!(again.contains("no further vaults to join"), "{again}");
}

#[test]
fn every_vault_of_the_account_attaches_to_one_server_with_all() {
    let a = Vault::init();
    let (data, key) = (a.dir.path(), a.secret_key.as_str());
    let server = spawn_server_with(rs_pass_server::Config {
        database_url: a.dir.path().join("server.db").display().to_string(),
        registration_token: Some(secrecy::SecretString::from("reg-token-for-tests")),
        ..rs_pass_server::Config::default()
    });
    let work = stdout(account(data, key, &["vault", "create", "--name", "Work"]));
    let work = work.trim();
    account(
        data,
        key,
        &["--vault", "Work", "add", "note", "--title", "Wiki"],
    )
    .success();

    // Without the token the first vault is refused and nothing else is tried.
    account(data, key, &["sync", "attach", "--server", &server, "--all"]).failure();
    let status = stdout(account(data, key, &["sync", "status", "--all"]));
    assert_eq!(status.matches("not attached").count(), 2, "{status}");

    bare()
        .env("RS_PASS_DATA_DIR", data)
        .env("RS_PASS_REGISTRATION_TOKEN", "reg-token-for-tests")
        .args(["--password-stdin", "--no-keystore"])
        .args(["sync", "attach", "--server", &server, "--all"])
        .write_stdin(format!("{PASSWORD}\n{key}\n"))
        .assert()
        .success();
    let status = stdout(account(data, key, &["sync", "status", "--all"]));
    assert_eq!(
        status.matches(&format!("server {server}")).count(),
        2,
        "{status}"
    );
    let personal = status
        .lines()
        .find_map(|l| l.strip_prefix("vault "))
        .and_then(|l| l.split_whitespace().next())
        .expect("personal vault id")
        .to_owned();

    // Device B joins both by vault id; joining needs no registration token.
    let b = tempfile::TempDir::new().expect("temp dir");
    let join = ["sync", "join", "--server", &server, "--vault-id", &personal];
    account(b.path(), key, &join).success();
    let join_work = ["vault", "join", "--server", &server, "--vault-id", work];
    account(b.path(), key, &join_work).success();
    let listed = stdout(account(b.path(), key, &["--vault", work, "list"]));
    assert!(listed.contains("Wiki"), "{listed}");
    account(b.path(), key, &["add", "note", "--title", "Diary"]).success();
    let pushed = stdout(account(b.path(), key, &["sync", "--all"]));
    assert!(pushed.contains("pushed 1"), "{pushed}");
    let pulled = stdout(account(data, key, &["sync", "--all"]));
    assert!(pulled.contains("pulled 1"), "{pulled}");
    assert!(stdout(account(data, key, &["list"])).contains("Diary"));
}

#[test]
fn combined_sync_status_and_scoped_disconnect() {
    let a = Vault::init();
    let path = a.dir.path().join("folder");
    let folder = path.to_str().expect("folder");
    a.out(&["sync", "attach", folder], &[]);
    let server = spawn_server(&a.dir.path().join("relay.db"));
    a.out(&["sync", "attach", "--server", &server], &[]);
    let s: serde_json::Value =
        serde_json::from_str(&a.out(&["sync", "status", "--json"], &[])).expect("status");
    assert_eq!(s["transport"]["kind"], "folder");
    assert_eq!(s["transports"][1]["server"], server);
    a.out(&["sync", "detach", "--transport", "folder"], &[]);
    let text = a.out(&["sync", "status"], &[]);
    assert!(text.contains(&server) && !text.contains(folder));
    a.out(&["sync", "attach", folder], &[]);
    a.out(&["sync", "detach", "--delete-from-server", "--yes"], &[]);
    let text = a.out(&["sync", "status"], &[]);
    assert!(text.contains(folder) && !text.contains(&server));
}
