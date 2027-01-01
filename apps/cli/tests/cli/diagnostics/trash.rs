use super::*;

#[test]
fn trash_events_require_opt_in_and_reach_reports_without_item_data() {
    let vault = Vault::init();
    let id = vault.out(
        &["add", "login", "--title", TITLE, "--username", USERNAME],
        &[ITEM_PASSWORD],
    );
    let id = id.trim();
    let quiet = vault
        .cmd(&["rm", id], &[])
        .env("RS_PASS_DATA_DIR", vault.dir.path())
        .env_remove("RS_PASS_LOG")
        .assert()
        .success()
        .stdout("")
        .get_output()
        .clone();
    assert!(!stderr(&quiet).contains("trash operation"));
    assert!(!stderr(&quiet).contains("rs_pass_vault"));
    vault.out(&["restore", id], &[]);

    let logs = vault.dir.path().join("logs");
    std::fs::create_dir(&logs).expect("logs");
    let log = logs.join("rs-pass-cli.log");
    let code = "CLI-PURGE-VAULT-NOTTRASHED";
    logged(&vault, &log, &["purge", id, "--yes"], &[])
        .assert()
        .code(1)
        .stdout("")
        .stderr(predicate::str::contains(format!("[{code}]")));
    for args in [
        ["rm", id].as_slice(),
        &["restore", id],
        &["rm", id],
        &["purge", id, "--yes"],
    ] {
        logged(&vault, &log, args, &[])
            .assert()
            .success()
            .stdout("");
    }
    let report = logged(&vault, &log, &["debug", "report"], &[])
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    let report = String::from_utf8(report).expect("report");
    let captured = std::fs::read_to_string(&log).expect("log");
    for text in [&captured, &report] {
        assert_events(text);
        assert!(text.contains(code));
        for private in [
            PASSWORD,
            &vault.secret_key,
            TITLE,
            USERNAME,
            ITEM_PASSWORD,
            id,
            arg(vault.dir.path()),
        ] {
            assert!(!text.contains(private), "item data entered diagnostics");
        }
    }
}

fn assert_events(text: &str) {
    let events: Vec<_> = text
        .lines()
        .filter_map(|line| line.split_once("rs_pass_vault::trash::operation_log: "))
        .collect();
    let mut explicit = Vec::new();
    let mut cleanup_events = 0;
    for (prefix, fields) in events {
        if fields.ends_with("operation=\"purge_many\"") {
            assert!(prefix.trim_end().ends_with("DEBUG"));
            assert!(matches!(
                fields,
                "trash operation started operation=\"purge_many\""
                    | "trash operation succeeded operation=\"purge_many\""
            ));
            cleanup_events += 1;
        } else {
            explicit.push((prefix, fields));
        }
    }
    // Each of the five vault commands and the report unlocks and checks retention.
    assert_eq!(cleanup_events, 12);
    let expected = [
        ("purge", "started", None),
        ("purge", "failed", Some("not_trashed")),
        ("trash", "started", None),
        ("trash", "succeeded", None),
        ("restore", "started", None),
        ("restore", "succeeded", None),
        ("trash", "started", None),
        ("trash", "succeeded", None),
        ("purge", "started", None),
        ("purge", "succeeded", None),
    ];
    assert_eq!(explicit.len(), expected.len(), "{text}");
    for ((prefix, fields), (operation, outcome, cause)) in explicit.into_iter().zip(expected) {
        assert!(
            prefix
                .trim_end()
                .ends_with(if cause.is_some() { "WARN" } else { "DEBUG" })
        );
        let cause = cause.map_or_else(String::new, |c| format!(" cause=\"{c}\""));
        assert_eq!(
            fields,
            format!("trash operation {outcome} operation=\"{operation}\"{cause}")
        );
    }
}
