use super::*;

#[test]
fn dev_secret_events_reach_the_reviewed_report_without_file_data() {
    let vault = Vault::init();
    let dir = vault.dir.path();
    let logs = dir.join("logs");
    std::fs::create_dir(&logs).expect("log dir");
    let log = logs.join("rs-pass-cli.log");
    let plain = dir.join("private-config.env");
    let encrypted = dir.join("private-config.rs-pass.env");
    let content = "PRIVATE_ENV_NAME=private-env-value\n";
    std::fs::write(&plain, content).expect("plaintext fixture");

    let args = ["secrets", "encrypt", arg(&plain), "-o", arg(&encrypted)];
    logged(&vault, &log, &args, &[]).assert().success();
    vault
        .cmd(&["secrets", "decrypt", arg(&encrypted)], &[])
        .env_remove("RS_PASS_LOG")
        .assert()
        .success()
        .stdout(content)
        .stderr("");
    logged(&vault, &log, &["secrets", "decrypt", arg(&encrypted)], &[])
        .assert()
        .success()
        .stdout(content);
    let failed = logged(&vault, &log, &["secrets", "decrypt", arg(&plain)], &[])
        .assert()
        .failure()
        .get_output()
        .clone();
    let code = "CLI-SECRETS-APP";
    assert!(stderr(&failed).contains(&format!("[{code}]")));

    let report = logged(&vault, &log, &["debug", "report"], &[])
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    let report = String::from_utf8(report).expect("UTF-8 report");
    let captured = std::fs::read_to_string(&log).expect("log");
    for text in [&captured, &report] {
        assert!(text.contains("rs_pass_devsecrets"));
        assert!(text.contains("dev secret operation succeeded"));
        assert!(text.contains("operation=\"encrypt\""));
        assert!(text.contains("operation=\"decrypt\""));
        assert!(text.contains("cause=\"not_encrypted\""));
        assert!(text.contains(code));
        for private in [
            "PRIVATE_ENV_NAME",
            "private-env-value",
            "private-config",
            arg(dir),
            PASSWORD,
            &vault.secret_key,
        ] {
            assert!(
                !text.contains(private),
                "protected fixture entered diagnostics"
            );
        }
    }
}
