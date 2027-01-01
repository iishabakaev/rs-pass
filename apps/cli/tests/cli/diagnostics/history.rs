use super::*;

const CHANGED_PASSWORD: &str = "private-history-replacement-password";
const MISSING_REVISION: &str = "1.0";

#[test]
fn history_events_require_opt_in_and_reach_reports_without_revision_or_item_data() {
    let vault = Vault::init();
    let id = vault.out(
        &["add", "login", "--title", TITLE, "--username", USERNAME],
        &[ITEM_PASSWORD],
    );
    let id = id.trim();
    vault.out(&["edit", id, "--secret", "password"], &[CHANGED_PASSWORD]);
    let quiet = vault
        .cmd(&["history", id, "--json"], &[])
        .env("RS_PASS_DATA_DIR", vault.dir.path())
        .env_remove("RS_PASS_LOG")
        .assert()
        .success()
        .stderr("")
        .get_output()
        .clone();
    let history: serde_json::Value = serde_json::from_slice(&quiet.stdout).expect("history JSON");
    let revision = history[0]["revision"].as_str().expect("revision");
    let logs = vault.dir.path().join("logs");
    std::fs::create_dir(&logs).expect("logs");
    let log = logs.join("rs-pass-cli.log");
    logged(&vault, &log, &["history", id, "--json"], &[])
        .assert()
        .success()
        .stdout(predicate::str::contains(revision));
    logged(&vault, &log, &["history", "restore", id, revision], &[])
        .assert()
        .success()
        .stdout("")
        .stderr(predicate::str::contains(format!(
            "Restored revision {revision} of {id}"
        )));
    // The existing CLI hint wraps a missing revision as its own application error.
    let code = "CLI-HISTORY-APP";
    logged(
        &vault,
        &log,
        &["history", "restore", id, MISSING_REVISION],
        &[],
    )
    .assert()
    .code(1)
    .stdout("")
    .stderr(predicate::str::contains(format!("[{code}]")));
    assert_eq!(
        vault.out(&["get", id, "--field", "password"], &[]),
        format!("{ITEM_PASSWORD}\n")
    );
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
        assert_eq!(text.matches(&format!("code={code}")).count(), 1);
        for private in [
            PASSWORD,
            &vault.secret_key,
            TITLE,
            USERNAME,
            ITEM_PASSWORD,
            CHANGED_PASSWORD,
            id,
            revision,
            arg(vault.dir.path()),
        ] {
            assert!(!text.contains(private), "history data entered diagnostics");
        }
    }
}

fn assert_events(text: &str) {
    let events: Vec<_> = text
        .lines()
        .filter_map(|line| line.split_once("rs_pass_vault::history::operation_log: "))
        .collect();
    let expected = [
        ("history", "started", None),
        ("history", "succeeded", None),
        ("restore_revision", "started", None),
        ("restore_revision", "succeeded", None),
        ("restore_revision", "started", None),
        ("restore_revision", "failed", Some("revision_not_found")),
    ];
    assert_eq!(events.len(), expected.len(), "{text}");
    for ((prefix, fields), (operation, outcome, cause)) in events.into_iter().zip(expected) {
        assert!(
            prefix
                .trim_end()
                .ends_with(if cause.is_some() { "WARN" } else { "DEBUG" })
        );
        let cause = cause.map_or_else(String::new, |c| format!(" cause=\"{c}\""));
        assert_eq!(
            fields,
            format!("item history operation {outcome} operation=\"{operation}\"{cause}")
        );
    }
}
