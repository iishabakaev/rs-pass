use super::*;

const SEPARATOR: &str = "private-generation-separator.example";

#[test]
fn generation_events_are_opt_in_and_reach_the_report_without_secrets_or_rules() {
    let vault = Vault::init();
    let dir = vault.dir.path();
    let password = ["generate", "--length", "64", "--avoid-ambiguous"];
    let phrase = [
        "generate",
        "--passphrase",
        "--words",
        "3",
        "--separator",
        SEPARATOR,
        "--capitalize",
    ];
    for args in [&password[..], &phrase[..]] {
        let output = vault
            .cmd(args, &[])
            .env_remove("RS_PASS_LOG")
            .assert()
            .success()
            .stderr(predicate::str::starts_with("strength: "))
            .get_output()
            .clone();
        assert!(!stderr(&output).contains("rs_pass_generator"));
        assert!(!stderr(&output).contains("generator operation"));
    }
    let logs = dir.join("logs");
    std::fs::create_dir(&logs).expect("log dir");
    let log = logs.join("rs-pass-cli.log");
    let mut secrets = Vec::new();
    for args in [&password[..], &phrase[..]] {
        let output = logged(&vault, &log, args, &[])
            .assert()
            .success()
            .stderr(predicate::str::starts_with("strength: "))
            .get_output()
            .stdout
            .clone();
        secrets.push(String::from_utf8(output).expect("UTF-8 secret"));
    }
    assert_eq!(secrets.first().expect("password").trim_end().len(), 64);
    assert_eq!(
        secrets
            .get(1)
            .expect("phrase")
            .trim_end()
            .split(SEPARATOR)
            .count(),
        3
    );
    for args in [
        vec!["generate", "--length", "0"],
        vec![
            "generate",
            "--passphrase",
            "--words",
            "2",
            "--separator",
            SEPARATOR,
        ],
    ] {
        logged(&vault, &log, &args, &[])
            .assert()
            .code(1)
            .stdout("")
            .stderr(predicate::str::contains("[CLI-GENERATE-APP]"));
    }
    let report = logged(&vault, &log, &["debug", "report"], &[])
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    let report = String::from_utf8(report).expect("UTF-8 report");
    let captured = std::fs::read_to_string(&log).expect("log");
    for text in [&captured, &report] {
        assert_generator_events(text);
        assert_eq!(text.matches("code=CLI-GENERATE-APP").count(), 2);
        for private in [SEPARATOR, PASSWORD, &vault.secret_key, arg(dir)]
            .into_iter()
            .chain(secrets.iter().map(|s| s.trim_end()))
        {
            assert!(
                !text.contains(private),
                "generation data entered diagnostics"
            );
        }
    }
}

fn assert_generator_events(text: &str) {
    let events: Vec<_> = text
        .lines()
        .filter(|line| line.contains("rs_pass_generator::"))
        .collect();
    let expected = [
        ("password", "started", None),
        ("password", "succeeded", None),
        ("passphrase", "started", None),
        ("passphrase", "succeeded", None),
        ("password", "started", None),
        ("password", "failed", Some("rules")),
        ("passphrase", "started", None),
        ("passphrase", "failed", Some("rules")),
    ];
    assert_eq!(events.len(), expected.len());
    for (event, (operation, outcome, cause)) in events.iter().zip(expected) {
        let (prefix, fields) = event
            .split_once("rs_pass_generator::operation_log: ")
            .expect("generator target");
        assert!(
            prefix
                .trim_end()
                .ends_with(if cause.is_some() { "WARN" } else { "DEBUG" })
        );
        let cause = cause.map_or_else(String::new, |c| format!(" cause=\"{c}\""));
        assert_eq!(
            fields,
            format!("generator operation {outcome} operation=\"{operation}\"{cause}")
        );
    }
}
