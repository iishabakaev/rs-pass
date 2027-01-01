use super::*;

#[test]
fn backup_events_require_opt_in_and_reach_reports_without_file_or_vault_data() {
    let vault = Vault::init();
    vault.out(
        &["add", "login", "--title", TITLE, "--username", USERNAME],
        &[ITEM_PASSWORD],
    );
    let dir = vault.dir.path();
    let quiet_copy = dir.join("private-quiet-backup.rspass");
    let quiet = vault
        .cmd(&["backup", "create", arg(&quiet_copy)], &[])
        .env("RS_PASS_DATA_DIR", dir)
        .env_remove("RS_PASS_LOG")
        .assert()
        .success()
        .stdout("")
        .get_output()
        .clone();
    assert!(!stderr(&quiet).contains("vault file operation"));
    assert!(!stderr(&quiet).contains("rs_pass_vault"));

    let logs = dir.join("logs");
    std::fs::create_dir(&logs).expect("log dir");
    let log = logs.join("rs-pass-cli.log");
    let copy = dir.join("private-logged-backup.rspass");
    let create = ["backup", "create", arg(&copy)];
    logged(&vault, &log, &create, &[])
        .assert()
        .success()
        .stdout("");
    let create_code = "CLI-BACKUP-VAULT-EXISTS";
    logged(&vault, &log, &create, &[])
        .assert()
        .code(1)
        .stdout("")
        .stderr(predicate::str::contains(format!("[{create_code}]")));

    let restore = ["backup", "restore", arg(&copy), "--yes"];
    logged(&vault, &log, &restore, &[])
        .assert()
        .success()
        .stdout("");
    logged(&vault, &log, &restore, &[])
        .assert()
        .code(1)
        .stdout("")
        .stderr(predicate::str::contains(format!("[{create_code}]")));
    vault
        .cmd(&["get", TITLE, "--field", "password"], &[])
        .env_remove("RS_PASS_LOG")
        .assert()
        .success()
        .stdout(format!("{ITEM_PASSWORD}\n"));

    let report = logged(&vault, &log, &["debug", "report"], &[])
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    let report = String::from_utf8(report).expect("UTF-8 report");
    let captured = std::fs::read_to_string(&log).expect("log");
    for text in [&captured, &report] {
        assert_backup_events(text);
        assert_eq!(text.matches("code=CLI-BACKUP-VAULT-EXISTS").count(), 2);
        for private in [
            PASSWORD,
            &vault.secret_key,
            &vault.secret_key.replace('-', ""),
            TITLE,
            USERNAME,
            ITEM_PASSWORD,
            arg(dir),
            "private-quiet-backup",
            "private-logged-backup",
        ] {
            assert!(!text.contains(private), "backup data entered diagnostics");
        }
    }
}

fn assert_backup_events(text: &str) {
    let events: Vec<_> = text
        .lines()
        .filter(|line| line.contains("rs_pass_vault::backup: "))
        .collect();
    let expected = [
        ("backup", "started", None),
        ("backup", "succeeded", None),
        ("backup", "started", None),
        ("backup", "failed", Some("exists")),
        ("restore", "started", None),
        ("restore", "succeeded", None),
        ("restore", "started", None),
        ("restore", "failed", Some("exists")),
    ];
    assert_eq!(events.len(), expected.len(), "{text}");
    for (event, (operation, outcome, cause)) in events.iter().zip(expected) {
        let (prefix, fields) = event
            .split_once("rs_pass_vault::backup: ")
            .expect("backup target");
        let failed = outcome == "failed";
        assert!(
            prefix
                .trim_end()
                .ends_with(if failed { "WARN" } else { "DEBUG" })
        );
        let cause = if failed {
            format!(" cause=\"{}\"", cause.expect("failure cause"))
        } else {
            String::new()
        };
        assert_eq!(
            fields,
            format!("vault file operation {outcome} operation=\"{operation}\"{cause}")
        );
    }
}
