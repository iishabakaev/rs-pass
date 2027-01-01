use rs_pass_crypto::SecretKey;
use rs_pass_vault::{Error, Scope};
use secrecy::SecretString;

use super::*;

const PRIVATE_NAME: &str = "private-account-rekey-vault";

#[test]
fn full_rekey_is_quiet_by_default_and_opt_in_events_reach_reports_without_keys() {
    let mut vault = Vault::init();
    vault.out(&["add", "login", "--title", TITLE], &[ITEM_PASSWORD]);
    let mut private = identities(&vault);
    let quiet = vault
        .cmd(&["account", "rekey", "--yes"], &[])
        .env("RS_PASS_DATA_DIR", vault.dir.path())
        .env_remove("RS_PASS_LOG")
        .assert()
        .success()
        .get_output()
        .clone();
    assert!(!stderr(&quiet).contains("account rekey started"));
    assert!(!stderr(&quiet).contains("rs_pass_vault"));
    private.push(String::from_utf8(quiet.stdout.clone()).expect("quiet kit"));
    vault.secret_key = new_key(&quiet);
    private.extend(identities(&vault));
    let log = log_path(&vault);
    let output = logged(&vault, &log, &["account", "rekey", "--yes"], &[])
        .assert()
        .success()
        .stderr(predicate::str::contains("rekeyed 1 vault(s)"))
        .get_output()
        .clone();
    assert!(matches!(
        open(&vault.path, &vault.secret_key),
        Err(Error::Unlock)
    ));
    let kit = String::from_utf8(output.stdout.clone()).expect("kit");
    vault.secret_key = new_key(&output);
    private.push(kit);
    private.extend(identities(&vault));
    assert!(vault.out(&["list"], &[]).contains(TITLE));
    assert_report(
        &vault,
        &log,
        &[("DEBUG", "started", None), ("DEBUG", "succeeded", None)],
        None,
        &private,
    );
}

#[test]
fn failed_and_partial_rekey_keep_old_vault_access_and_return_the_new_kit_without_false_success() {
    let vault = Vault::init();
    vault.out(&["add", "login", "--title", TITLE], &[ITEM_PASSWORD]);
    let mut private = identities(&vault);
    let folder = vault.dir.path().join("private-account-rekey-folder");
    let mut account = open(&vault.path, &vault.secret_key).expect("unlock");
    account.sync_attach(&folder).expect("attach");
    let devices = folder.join(account.id().to_string()).join("devices");
    std::fs::remove_dir_all(&devices).expect("remove devices");
    std::fs::write(&devices, b"private-account-rekey-obstruction").expect("block folder");
    let log = log_path(&vault);
    let code = "CLI-ACCOUNT-IO-EXISTS";
    logged(&vault, &log, &["account", "rekey", "--yes"], &[])
        .assert()
        .code(1)
        .stdout("")
        .stderr(predicate::str::contains(format!("[{code}]")));
    assert!(open(&vault.path, &vault.secret_key).is_ok());
    let mut local = account
        .create_vault(account.kek(), vault.dir.path(), PRIVATE_NAME)
        .expect("local sibling");
    let local_path = rs_pass_vault::vault_path_in(vault.dir.path(), local.id());
    let original = account.list(Scope::All).expect("list")[0].id;
    let mut copy = account.get(original).expect("original");
    copy.vault_id = local.id();
    copy.title = "Work entry".to_owned();
    local.put(copy).expect("work entry");
    drop((account, local));
    private.extend(vault_identities(&local_path, &vault.secret_key));
    let output = logged(&vault, &log, &["account", "rekey", "--yes"], &[])
        .assert()
        .code(1)
        .stderr(predicate::str::contains("Keep BOTH Emergency Kits"))
        .stderr(predicate::str::contains("account rekey --resume"))
        .stderr(predicate::str::contains(format!("[{code}]")))
        .stderr(predicate::str::contains("NOT rekeyed"))
        .stderr(predicate::str::contains("rekeyed 1 vault(s)"))
        .get_output()
        .clone();
    let key = new_key(&output);
    assert!(matches!(
        open(&local_path, &vault.secret_key),
        Err(Error::Unlock)
    ));
    assert!(open(&local_path, &key).is_ok());
    let old = open(&vault.path, &vault.secret_key).expect("old key retained");
    assert!(
        old.list(Scope::All)
            .expect("items")
            .iter()
            .any(|item| item.title == TITLE)
    );
    assert!(matches!(open(&vault.path, &key), Err(Error::Unlock)));
    private.extend(vault_identities(&local_path, &key));
    private.push(String::from_utf8(output.stdout).expect("kit"));
    assert_report(
        &vault,
        &log,
        &[
            ("DEBUG", "started", None),
            ("WARN", "failed", Some("sync")),
            ("DEBUG", "started", None),
            ("WARN", "vault skipped", Some("sync")),
            ("WARN", "partially completed", None),
        ],
        Some(code),
        &private,
    );
    drop(old);
    std::fs::remove_file(&devices).expect("restore destination");
    std::fs::create_dir(&devices).expect("devices");
    finish_with_saved_kit(vault, &local_path, key);
}

fn finish_with_saved_kit(mut vault: Vault, work: &Path, key: String) {
    let args = ["account", "rekey", "--resume", "--yes"];
    vault
        .cmd(&args, &[&vault.secret_key])
        .env("RS_PASS_DATA_DIR", vault.dir.path())
        .assert()
        .code(1)
        .stdout("");
    vault
        .cmd(&args, &[&key])
        .env("RS_PASS_DATA_DIR", vault.dir.path())
        .assert()
        .success()
        .stdout("");
    assert!(open(&vault.path, &vault.secret_key).is_err());
    vault.secret_key = key;
    assert!(vault.out(&["list"], &[]).contains(TITLE));
    let identity = vault.out(&["account", "key"], &[]);
    work.clone_into(&mut vault.path);
    assert!(vault.out(&["list"], &[]).contains("Work entry"));
    assert_eq!(identity, vault.out(&["account", "key"], &[]));
}

#[cfg(unix)]
#[test]
fn late_header_error_locks_the_cli_session_and_resumes_from_work() {
    let mut vault = Vault::init();
    let dir = vault.dir.path();
    vault.out(&["add", "login", "--title", TITLE], &[ITEM_PASSWORD]);
    let personal = open(&vault.path, &vault.secret_key).expect("personal");
    let mut work = personal
        .create_vault(personal.kek(), dir, PRIVATE_NAME)
        .expect("work");
    let path = rs_pass_vault::vault_path_in(dir, work.id());
    let mut copy = personal
        .get(personal.list(Scope::All).expect("list")[0].id)
        .expect("entry");
    copy.vault_id = work.id();
    copy.title = "Work entry".to_owned();
    work.put(copy).expect("work item");
    work.sync_attach(&dir.join("work-folder")).expect("attach");
    work.reject_rekey_header_for_tests(true).expect("fault");
    drop((personal, work));
    let session = vault
        .cmd(&["unlock", "--timeout", "1m"], &[])
        .env_remove("RS_PASS_SESSION")
        .env("RS_PASS_DATA_DIR", dir)
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    let session = String::from_utf8(session).expect("session");
    let socket = Path::new(session.split('\'').nth(1).expect("socket"));
    assert!(socket.exists());
    let log = log_path(&vault);
    let output = logged(&vault, &log, &["account", "rekey", "--yes"], &[])
        .env("RS_PASS_SESSION", socket)
        .env("RS_PASS_DATA_DIR", dir)
        .assert()
        .code(1)
        .stderr(predicate::str::contains("announced, local switch pending"))
        .stderr(predicate::str::contains("Keep BOTH Emergency Kits"))
        .stderr(predicate::str::contains("rekeyed 1 vault(s)"))
        .get_output()
        .clone();
    assert!(!socket.exists());
    let key = new_key(&output);
    let captured = std::fs::read_to_string(log).expect("log");
    assert!(!captured.contains("account rekey succeeded"));
    assert!(captured.contains("account rekey partially completed"));
    assert!(!captured.contains(&key) && !captured.contains(&vault.secret_key));
    assert!(open(&vault.path, &vault.secret_key).is_err());
    let switched = open(&vault.path, &key).expect("personal on new key");
    assert_eq!(
        switched.list(Scope::All).expect("personal items")[0].title,
        TITLE
    );
    let member = switched.member_key().to_text();
    drop(switched);
    assert!(open(&path, &key).is_err());
    let old = open(&path, &vault.secret_key).expect("old work key");
    assert_eq!(
        old.list(Scope::All).expect("work items")[0].title,
        "Work entry"
    );
    old.reject_rekey_header_for_tests(false)
        .expect("remove fault");
    drop(old);
    vault.path = path;
    vault
        .cmd(&["account", "rekey", "--resume", "--yes"], &[&key])
        .env("RS_PASS_DATA_DIR", dir)
        .assert()
        .success()
        .stdout("");
    vault.secret_key = key;
    assert!(vault.out(&["list"], &[]).contains("Work entry"));
    assert_eq!(vault.out(&["account", "key"], &[]).trim(), member);
}

#[cfg(unix)]
#[test]
fn relative_path_and_link_select_one_file_and_preserve_local_activity() {
    let mut vault = Vault::init();
    let dir = vault.dir.path();
    vault.out(&["add", "login", "--title", TITLE], &[ITEM_PASSWORD]);
    let link = dir.join("alias.rspass");
    std::os::unix::fs::symlink(&vault.path, &link).expect("link");
    let mut file = open(&vault.path, &vault.secret_key).expect("file");
    file.local_put("activity-test", b"before").expect("local");
    drop(file);
    for relative in ["./vault.rspass", "./alias.rspass"] {
        vault.path = relative.into();
        let output = vault
            .cmd(&["account", "rekey", "--yes"], &[])
            .current_dir(dir)
            .env("RS_PASS_DATA_DIR", dir)
            .assert()
            .success()
            .stderr(predicate::str::contains("rekeyed 1 vault(s)"))
            .get_output()
            .clone();
        vault.secret_key = new_key(&output);
        let status = vault
            .cmd(&["sync", "status", "--all", "--json"], &[])
            .current_dir(dir)
            .env("RS_PASS_DATA_DIR", dir)
            .assert()
            .success()
            .get_output()
            .stdout
            .clone();
        let statuses: Vec<serde_json::Value> = serde_json::from_slice(&status).expect("status");
        assert_eq!(statuses.len(), 1);
        let opened = open(&link, &vault.secret_key).expect("new key");
        assert_eq!(opened.list(Scope::All).expect("items")[0].title, TITLE);
        assert_eq!(
            opened
                .local_get("activity-test")
                .expect("activity")
                .as_deref(),
            Some(b"before".as_slice())
        );
        assert_eq!(
            rs_pass_vault::account_vaults(dir, &opened, &link).expect("files"),
            std::slice::from_ref(&link)
        );
    }
}

fn new_key(output: &std::process::Output) -> String {
    String::from_utf8_lossy(&output.stdout)
        .split_whitespace()
        .find(|word| word.starts_with("RP1-"))
        .expect("new Secret Key in Emergency Kit")
        .to_owned()
}

fn open(path: &Path, key: &str) -> rs_pass_vault::Result<rs_pass_vault::Vault> {
    rs_pass_vault::Vault::unlock(
        path,
        &SecretString::from(PASSWORD),
        &SecretKey::parse(key).expect("Secret Key"),
    )
}

fn identities(vault: &Vault) -> Vec<String> {
    vault_identities(&vault.path, &vault.secret_key)
}

fn vault_identities(path: &Path, secret_key: &str) -> Vec<String> {
    let vault = open(path, secret_key).expect("unlock");
    let member = vault.member_key();
    // Existing unlock/sync events retain opaque vault, item and device IDs. The exact
    // rekey-event schema below excludes all IDs; these values stay out of the whole log.
    vec![
        secret_key.to_owned(),
        secret_key.replace('-', ""),
        member.to_text(),
        member.safety_number(),
        format!("{:?}", member.user_id),
    ]
}

fn log_path(vault: &Vault) -> std::path::PathBuf {
    let logs = vault.dir.path().join("logs");
    std::fs::create_dir(&logs).expect("log directory");
    logs.join("rs-pass-cli.log")
}

fn assert_report(
    vault: &Vault,
    log: &Path,
    expected: &[(&str, &str, Option<&str>)],
    code: Option<&str>,
    private: &[String],
) {
    let report = logged(vault, log, &["debug", "report"], &[])
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    let report = String::from_utf8(report).expect("report");
    let captured = std::fs::read_to_string(log).expect("log");
    for (source, text) in [("log", &captured), ("report", &report)] {
        assert_events(text, expected);
        if let Some(code) = code {
            assert!(text.contains(code));
        }
        for (index, value) in private
            .iter()
            .map(String::as_str)
            .chain([
                PASSWORD,
                ITEM_PASSWORD,
                TITLE,
                PRIVATE_NAME,
                "private-account-rekey-obstruction",
                arg(vault.dir.path()),
            ])
            .enumerate()
        {
            assert!(
                !text.contains(value),
                "private value {index} entered {source}"
            );
        }
    }
}

fn assert_events(text: &str, expected: &[(&str, &str, Option<&str>)]) {
    let events: Vec<_> = text
        .lines()
        .filter(|line| line.contains("rs_pass_vault::rekey::operation_log: "))
        .collect();
    assert_eq!(events.len(), expected.len());
    for (event, (level, outcome, cause)) in events.iter().zip(expected) {
        let (prefix, fields) = event
            .split_once("rs_pass_vault::rekey::operation_log: ")
            .expect("account rekey target");
        assert!(prefix.trim_end().ends_with(level));
        let suffix = cause.map_or_else(String::new, |cause| format!(" cause=\"{cause}\""));
        assert_eq!(
            fields,
            format!("account rekey {outcome} operation=\"rekey_account\"{suffix}")
        );
    }
}
