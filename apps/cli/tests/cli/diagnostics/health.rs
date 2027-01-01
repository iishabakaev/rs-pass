use super::*;

#[test]
fn offline_health_events_are_opt_in_and_reach_the_reviewed_report_without_item_data() {
    let vault = Vault::init();
    let dir = vault.dir.path();
    vault.out(
        &[
            "add",
            "login",
            "--title",
            TITLE,
            "--username",
            USERNAME,
            "--url",
            &format!("http://{URL_HOST}/login"),
        ],
        &[ITEM_PASSWORD],
    );
    let default = vault
        .cmd(&["health"], &[])
        .env_remove("RS_PASS_LOG")
        .assert()
        .success()
        .get_output()
        .clone();
    assert!(!stderr(&default).contains("health operation"));
    assert!(!stderr(&default).contains("rs_pass_health"));
    let logs = dir.join("logs");
    std::fs::create_dir(&logs).expect("log dir");
    let log = logs.join("rs-pass-cli.log");
    let output = logged(&vault, &log, &["health"], &[])
        .assert()
        .success()
        .stdout(predicate::str::contains(TITLE))
        .get_output()
        .stdout
        .clone();
    assert_eq!(output, default.stdout);
    let report = logged(&vault, &log, &["debug", "report"], &[])
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    let report = String::from_utf8(report).expect("UTF-8 report");
    let captured = std::fs::read_to_string(&log).expect("log");
    for text in [&captured, &report] {
        let events: Vec<_> = text
            .lines()
            .filter(|line| line.contains("rs_pass_health::"))
            .collect();
        assert_eq!(events.len(), 2);
        assert!(
            events
                .first()
                .expect("start")
                .contains("health operation started operation=\"analyze\"")
        );
        assert!(
            events
                .get(1)
                .expect("success")
                .contains("health operation succeeded operation=\"analyze\"")
        );
        assert!(!text.contains("check_breaches"));
        for private in [
            TITLE,
            USERNAME,
            ITEM_PASSWORD,
            URL_HOST,
            PASSWORD,
            &vault.secret_key,
            arg(dir),
        ] {
            assert!(
                !text.contains(private),
                "protected fixture entered diagnostics"
            );
        }
    }
}
