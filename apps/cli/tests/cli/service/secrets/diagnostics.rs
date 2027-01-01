use super::*;

fn read(fixture: &Fixture, log: Option<&Path>, references: &[&str]) -> assert_cmd::Command {
    let mut command = bare();
    command
        .args(["service", "read", "--token-file"])
        .arg(&fixture.token)
        .args(references)
        .env_remove("RS_PASS_SERVICE_TOKEN")
        .env_remove("RS_PASS_LOG")
        .env("RS_PASS_DATA_DIR", fixture.owner.dir.path())
        .timeout(Duration::from_secs(10));
    if let Some(log) = log {
        command
            .env("RS_PASS_LOG", "debug")
            .arg("--log-file")
            .arg(log);
    }
    command
}

fn events(log: &Path) -> String {
    std::fs::read_to_string(log)
        .expect("log")
        .lines()
        .filter(|line| line.contains("reference_log"))
        .fold(String::new(), |mut text, line| {
            text.push_str(line);
            text.push('\n');
            text
        })
}

fn failed(command: &mut assert_cmd::Command, log: &Path, stage: &str) {
    let output = command.assert().code(1).stdout("").get_output().clone();
    let stderr = String::from_utf8(output.stderr).expect("stderr");
    let code = stderr
        .rsplit_once('[')
        .expect("command diagnostic")
        .1
        .trim_end()
        .strip_suffix(']')
        .expect("code suffix");
    let captured = std::fs::read_to_string(log).expect("log");
    assert!(captured.contains(code));
    let stages = events(log);
    assert!(stages.lines().any(|line| {
        line.contains("WARN") && line.contains(stage) && line.contains("stage failed")
    }));
    assert!(
        !stages
            .lines()
            .any(|line| { line.contains("stage=Resolve") && line.contains("stage succeeded") })
    );
}

#[test]
fn service_reference_stages_keep_single_pull_and_private_all_or_nothing_failures() {
    let mut fixture = Fixture::new();
    let dir = fixture.owner.dir.path().to_owned();
    let logs = dir.join("logs");
    std::fs::create_dir(&logs).expect("logs");
    let id = fixture.owner_vault().id();
    let reference = format!("rs-pass://{id}/CI%2FDeploy/password");
    let username = format!("rs-pass://{id}/CI%2FDeploy/username");
    read(&fixture, None, &[&reference])
        .assert()
        .success()
        .stdout("reference-secret\n")
        .stderr("");
    let success = logs.join("reference-success.log");
    read(&fixture, Some(&success), &[&reference, &username])
        .assert()
        .success()
        .stdout("reference-secret\napp\n");
    let stages = events(&success);
    assert_eq!(
        stages.matches("stage=Open").count(),
        2,
        "one start and success"
    );
    assert_eq!(stages.matches("stage=Lookup").count(), 4, "two lookups");
    assert!(!stages.contains("stage failed"));

    let invalid = logs.join("reference-invalid.log");
    failed(
        &mut read(
            &fixture,
            Some(&invalid),
            &[
                &reference,
                "rs-pass://private-unlisted-vault/private-item/private-field",
            ],
        ),
        &invalid,
        "stage=Validate",
    );
    assert!(!events(&invalid).contains("stage=Open"));
    let malformed = logs.join("reference-malformed.log");
    read(&fixture, Some(&malformed), &["private-malformed-reference"])
        .assert()
        .code(2)
        .stdout("")
        .stderr("error: expected rs-pass://<vault>/<item>/<field>\n");
    assert!(events(&malformed).contains("stage=Validate cause=APP"));
    assert!(!events(&malformed).contains("stage=Open"));
    let missing = format!("rs-pass://{id}/private-missing-item/password");
    let lookup = logs.join("reference-lookup.log");
    failed(
        &mut read(&fixture, Some(&lookup), &[&reference, &missing]),
        &lookup,
        "stage=Lookup",
    );
    assert!(events(&lookup).contains("stage=Lookup cause=APP"));
    let field = format!("rs-pass://{id}/CI%2FDeploy/private-missing-field");
    let field_log = logs.join("reference-field.log");
    failed(
        &mut read(&fixture, Some(&field_log), &[&field]),
        &field_log,
        "stage=Lookup",
    );

    let server = fixture.server.as_ref().expect("server").url.clone();
    fixture.stop_server();
    let unavailable = logs.join("reference-unavailable.log");
    failed(
        &mut read(&fixture, Some(&unavailable), &[&reference]),
        &unavailable,
        "stage=Open",
    );
    assert!(!events(&unavailable).contains("stage=Lookup"));
    verify_report(
        &fixture,
        &[success, invalid, malformed, lookup, field_log, unavailable],
        &server,
    );
}

fn verify_report(fixture: &Fixture, logs: &[PathBuf], server: &str) {
    let dir = fixture.owner.dir.path();
    let reference = format!(
        "rs-pass://{}/CI%2FDeploy/password",
        fixture.owner_vault().id()
    );
    let token = std::fs::read_to_string(&fixture.token).expect("token");
    let report = fixture
        .owner
        .cmd(&["debug", "report"], &[])
        .env("RS_PASS_DATA_DIR", dir)
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    let report = String::from_utf8(report).expect("report");
    for log in logs {
        let captured = std::fs::read_to_string(log).expect("log");
        for line in events(log).lines() {
            assert!(report.contains(line));
        }
        for text in [&captured, &report] {
            for private in [
                &reference,
                "CI%2FDeploy",
                "CI/Deploy",
                "reference-secret",
                "rs-pass://private-unlisted-vault/private-item/private-field",
                "private-malformed-reference",
                "private-unlisted-vault",
                "private-item",
                "private-field",
                "private-missing-item",
                "private-missing-field",
                &token,
                &fixture.public,
                server,
                &dir.display().to_string(),
                PASSWORD,
                &fixture.owner.secret_key,
            ] {
                assert!(
                    !text.contains(private),
                    "reference data entered diagnostics"
                );
            }
        }
    }
}
