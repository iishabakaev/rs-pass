//! Logs never hold secrets, names, item contents or paths (`docs/product/diagnostics.md`); a
//! failure shows the same error code on stderr and in the log; `debug report` counts only.

use std::path::Path;

use predicates::prelude::*;

use crate::{PASSWORD, Vault};

mod ansible;
mod archive;
mod backup;
mod devsecrets;
mod generator;
mod health;
mod history;
mod hotp;
mod import_export;
mod lifecycle;
mod membership;
mod otp;
mod references;
mod rekey;
mod service_accounts;
mod trash;

const TITLE: &str = "Harbor Ledger";
const USERNAME: &str = "marisol.quist";
const ITEM_PASSWORD: &str = "tundra-pepper-violet-88";
const URL_HOST: &str = "ledger.harbor.example";
const EXPORT_PASSWORD: &str = "quartz-meadow-ferry-oracle-47";

#[test]
fn checkpoint_operations_report_completion_and_detached_failure() {
    let vault = Vault::init();
    let dir = vault.dir.path();
    let logs = dir.join("logs");
    std::fs::create_dir(&logs).expect("log dir");
    let log = logs.join("rs-pass-cli.log");
    let folder = dir.join("private-checkpoint-folder");
    logged(&vault, &log, &["sync", "prune"], &[])
        .assert()
        .code(1)
        .stderr(predicate::str::contains("[CLI-SYNC-VAULT-DETACHED]"));
    vault.out(&["add", "login", "--title", TITLE], &[ITEM_PASSWORD]);
    vault.out(&["sync", "attach", arg(&folder)], &[]);
    logged(&vault, &log, &["sync", "compact"], &[])
        .assert()
        .success();
    let output = logged(&vault, &log, &["debug", "report"], &[])
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    let report = String::from_utf8(output).expect("report");
    let captured = std::fs::read_to_string(log).expect("log");
    for text in [&captured, &report] {
        assert!(text.contains("checkpoint operation completed operation=\"compact\""));
        assert!(
            text.contains(
                "checkpoint operation failed operation=\"reclaim\" cause=\"not_attached\""
            )
        );
        assert_eq!(text.matches("CLI-SYNC-VAULT-DETACHED").count(), 1);
        for value in [
            PASSWORD,
            &vault.secret_key,
            TITLE,
            ITEM_PASSWORD,
            arg(dir),
            "private-checkpoint-folder",
        ] {
            assert!(
                !text.contains(value),
                "private checkpoint input entered diagnostics"
            );
        }
    }
}

#[test]
fn refused_device_log_shows_and_logs_a_code_without_turning_the_round_into_a_failure() {
    use rs_pass_crypto::SecretKey;
    use secrecy::SecretString;

    let vault = Vault::init();
    let folder = vault.dir.path().join("shared");
    let log = vault.dir.path().join("cli.log");
    vault.out(&["sync", "attach", arg(&folder)], &[]);
    let peer_dir = tempfile::tempdir().expect("peer dir");
    let peer_path = peer_dir.path().join("vault.rspass");
    let key = SecretKey::parse(&vault.secret_key).expect("key");
    let password = SecretString::from(PASSWORD);
    let own = rs_pass_vault::Vault::unlock(&vault.path, &password, &key).expect("unlock");
    let id = own.id();
    drop(own);
    let peer =
        rs_pass_vault::Vault::join(&folder.join(id.to_string()), &peer_path, &password, &key)
            .expect("join");
    let device = peer
        .devices()
        .expect("devices")
        .into_iter()
        .find(|d| d.current)
        .expect("peer")
        .id;
    drop(peer);
    let peer = Vault {
        dir: peer_dir,
        path: peer_path,
        secret_key: vault.secret_key.clone(),
    };
    peer.out(
        &["add", "login", "--title", TITLE, "--username", USERNAME],
        &[ITEM_PASSWORD],
    );
    peer.out(&["sync"], &[]);
    let path = folder
        .join(id.to_string())
        .join("devices")
        .join(format!("{device}.log"));
    let mut bytes = std::fs::read(&path).expect("log");
    let at = bytes.len() - 80;
    *bytes.get_mut(at).expect("frame") ^= 1;
    std::fs::write(path, bytes).expect("corrupt log");

    let output = logged(&vault, &log, &["sync"], &[])
        .assert()
        .success()
        .get_output()
        .clone();
    let code = "CLI-SYNC-PROTO-SIGNATURE";
    assert!(
        stderr(&output).contains(&format!("[{code}]")),
        "{}",
        stderr(&output)
    );
    assert!(stderr(&output).contains(&device.to_string()));
    let captured = std::fs::read_to_string(log).expect("log");
    assert!(captured.contains(code));
    for value in [
        PASSWORD,
        &vault.secret_key,
        TITLE,
        USERNAME,
        ITEM_PASSWORD,
        arg(vault.dir.path()),
    ] {
        assert!(!captured.contains(value), "log holds {value:?}");
    }
}

#[test]
fn other_command_failures_show_and_log_codes_without_user_data() {
    let vault = Vault::init();
    let dir = vault.dir.path();
    let logs = dir.join("logs");
    std::fs::create_dir(&logs).expect("log dir");
    let log = logs.join("rs-pass-cli.log");
    let missing = dir.join("missing-cobalt-token");
    let cases: &[(&[&str], &str)] = &[
        (&["get", TITLE], "CLI-GET-APP"),
        (
            &["get", "00000000-0000-4000-8000-000000000001"],
            "CLI-GET-VAULT-NOTFOUND",
        ),
        (
            &["backup", "create", arg(&vault.path)],
            "CLI-BACKUP-VAULT-EXISTS",
        ),
        (&["init"], "CLI-INIT-APP"),
        (&["generate", "--length", "0"], "CLI-GENERATE-APP"),
        (
            &["secrets", "decrypt", arg(&missing)],
            "CLI-SECRETS-IO-NOTFOUND",
        ),
    ];
    for (args, code) in cases {
        logged(&vault, &log, args, &[])
            .assert()
            .code(1)
            .stdout("")
            .stderr(predicate::str::contains(format!("[{code}]")));
    }

    // Machine commands bypass Context and accept --log-file without vault globals.
    crate::bare()
        .args(["--log-file", arg(&log)])
        .args(["service", "read", "rs-pass://personal/login/password"])
        .args(["--token-file", arg(&missing)])
        .env("RS_PASS_LOG", "debug")
        .env("RS_PASS_DATA_DIR", dir)
        .assert()
        .code(1)
        .stdout("")
        .stderr(predicate::str::contains("[CLI-SERVICE-IO-NOTFOUND]"));

    let report = logged(&vault, &log, &["debug", "report"], &[])
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    let report = String::from_utf8(report).expect("report");
    let log = std::fs::read_to_string(log).expect("log");
    for text in [&log, &report] {
        for code in cases
            .iter()
            .map(|(_, code)| *code)
            .chain(["CLI-SERVICE-IO-NOTFOUND"])
        {
            assert!(text.contains(code), "{code} missing:\n{text}");
        }
        for value in [PASSWORD, &vault.secret_key, TITLE, "cobalt", arg(dir)] {
            assert!(!text.contains(value), "holds {value:?}:\n{text}");
        }
    }
}

#[test]
fn usage_errors_remain_code_two_without_diagnostic_codes() {
    let vault = Vault::init();
    let log = vault.dir.path().join("rs-pass-cli.log");
    // One parser error and one command-level Usage after logging has started.
    for args in [
        &["get"][..],
        &["service", "read", "rs-pass://personal/login/password"],
    ] {
        logged(&vault, &log, args, &[])
            .assert()
            .code(2)
            .stderr(predicate::str::contains("CLI-").not());
    }
    let log = std::fs::read_to_string(log).expect("log");
    assert!(!log.contains("command failed"), "{log}");
}

fn arg(path: &Path) -> &str {
    path.to_str().expect("utf-8 path")
}

/// `cmd` with debug logs appended to `log` and the data dir in the temp dir.
fn logged(vault: &Vault, log: &Path, args: &[&str], lines: &[&str]) -> assert_cmd::Command {
    let mut cmd = vault.cmd(&["--log-file", arg(log)], lines);
    cmd.args(args)
        .env("RS_PASS_LOG", "debug")
        .env("RS_PASS_DATA_DIR", vault.dir.path());
    cmd
}

fn stderr(output: &std::process::Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

#[test]
fn debug_logs_of_a_session_hold_no_secret_name_or_path() {
    let vault = Vault::init();
    let dir = vault.dir.path();
    // In the data dir's log folder, so `debug report` embeds it.
    let logs = dir.join("logs");
    std::fs::create_dir(&logs).expect("log dir");
    let log = logs.join("rs-pass-cli.log");
    let folder = dir.join("sync-folder-cobalt");
    let export = dir.join("export-cobalt.rspx");
    let garbage = dir.join("import-cobalt.json");
    std::fs::write(&garbage, "{ not json").expect("fixture");
    let url = format!("https://{URL_HOST}/login");

    let add = [
        "add",
        "login",
        "--title",
        TITLE,
        "--username",
        USERNAME,
        "--url",
        &url,
    ];
    logged(&vault, &log, &add, &[ITEM_PASSWORD])
        .assert()
        .success();
    logged(&vault, &log, &["sync", "attach", arg(&folder)], &[])
        .assert()
        .success();
    logged(&vault, &log, &["sync"], &[]).assert().success();
    logged(&vault, &log, &["export", arg(&export)], &[EXPORT_PASSWORD])
        .assert()
        .success();

    // Failures: the code on stderr is the code in the log.
    let again = logged(&vault, &log, &["export", arg(&export)], &[EXPORT_PASSWORD])
        .assert()
        .failure()
        .stderr(predicate::str::contains("[CLI-EXPORT-APP]"));
    assert!(stderr(again.get_output()).contains(arg(&export)));
    logged(
        &vault,
        &log,
        &["import", arg(&garbage), "--format", "bitwarden-json"],
        &[],
    )
    .assert()
    .failure()
    .stderr(predicate::str::contains("[CLI-IMPORT-FILE-PARSE]"));
    let mut wrong = crate::bare();
    wrong
        .args(["--password-stdin", "--no-keystore", "--log-file", arg(&log)])
        .args(["--vault", arg(&vault.path), "list"])
        .env("RS_PASS_LOG", "debug")
        .env("RS_PASS_DATA_DIR", dir)
        .write_stdin(format!("wrong-{PASSWORD}\n{}\n", vault.secret_key))
        .assert()
        .failure()
        .stderr(predicate::str::contains("[CLI-UNLOCK-VAULT-PASSWORD]"));

    let report = dir.join("report-cobalt.txt");
    logged(
        &vault,
        &log,
        &["debug", "report", "--output", arg(&report)],
        &[],
    )
    .assert()
    .success()
    .stdout(predicate::str::contains("items: login 1"));

    let text = std::fs::read_to_string(&log).expect("log");
    for code in [
        "CLI-EXPORT-APP",
        "CLI-IMPORT-FILE-PARSE",
        "CLI-UNLOCK-VAULT-PASSWORD",
    ] {
        assert!(text.contains(code), "{code} not logged:\n{text}");
    }
    assert!(
        text.contains("unlocked") && text.contains("synced"),
        "{text}"
    );
    let report = std::fs::read_to_string(&report).expect("report");
    assert!(
        report.contains("== rs-pass-cli.log") && report.contains("CLI-IMPORT-FILE-PARSE"),
        "{report}"
    );
    let secret_key_bare = vault.secret_key.replace('-', "");
    let forbidden = [
        PASSWORD,
        vault.secret_key.as_str(),
        secret_key_bare.as_str(),
        TITLE,
        USERNAME,
        ITEM_PASSWORD,
        URL_HOST,
        EXPORT_PASSWORD,
        "cobalt",
        arg(dir),
    ];
    for (name, text) in [("log", &text), ("report", &report)] {
        for value in forbidden {
            assert!(!text.contains(value), "{name} holds {value:?}:\n{text}");
        }
    }
}
