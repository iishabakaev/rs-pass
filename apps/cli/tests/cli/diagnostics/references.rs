use super::*;

#[test]
fn local_reference_outcomes_are_opt_in_and_reports_exclude_lookup_data() {
    let vault = Vault::init();
    vault.out(
        &["add", "login", "--title", TITLE, "--username", USERNAME],
        &[ITEM_PASSWORD],
    );
    let reference = "rs-pass://-/Harbor%20Ledger/password";
    vault
        .cmd(&["read", reference], &[])
        .env_remove("RS_PASS_LOG")
        .assert()
        .success()
        .stdout(format!("{ITEM_PASSWORD}\n"))
        .stderr("");
    let dir = vault.dir.path();
    let logs = dir.join("logs");
    std::fs::create_dir(&logs).expect("logs");
    let log = logs.join("rs-pass-cli.log");
    logged(&vault, &log, &["read", reference], &[])
        .assert()
        .success()
        .stdout(format!("{ITEM_PASSWORD}\n"));

    let plain = dir.join("reference-private.env");
    let encrypted = dir.join("reference-encrypted.env");
    std::fs::write(&plain, format!("PRIVATE_REFERENCE_ENV={reference}\n")).expect("fixture");
    vault.out(
        &["secrets", "encrypt", arg(&plain), "-o", arg(&encrypted)],
        &[],
    );
    logged(
        &vault,
        &log,
        &["secrets", "decrypt", arg(&encrypted), "--resolve"],
        &[],
    )
    .assert()
    .success()
    .stdout(format!("PRIVATE_REFERENCE_ENV={ITEM_PASSWORD}\n"));
    let failed = logged(
        &vault,
        &log,
        &["read", "rs-pass://-/Harbor%20Ledger/private-missing-field"],
        &[],
    )
    .assert()
    .code(1)
    .stdout("")
    .get_output()
    .clone();
    let code = "CLI-READ-APP";
    assert!(stderr(&failed).contains(&format!("[{code}]")));
    let report = logged(&vault, &log, &["debug", "report"], &[])
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    let report = String::from_utf8(report).expect("report");
    let captured = std::fs::read_to_string(log).expect("log");
    for text in [&captured, &report] {
        assert!(text.contains("source=Local stage=Resolve"));
        assert_eq!(text.matches("vault reference stage succeeded").count(), 2);
        assert!(text.contains("source=Local stage=Resolve cause=APP"));
        assert!(text.contains("WARN"));
        assert!(text.contains("vault reference stage failed"));
        assert!(text.contains(code));
        for private in [
            reference,
            "Harbor%20Ledger",
            TITLE,
            USERNAME,
            ITEM_PASSWORD,
            "private-missing-field",
            "PRIVATE_REFERENCE_ENV",
            "reference-private",
            "reference-encrypted",
            arg(dir),
            PASSWORD,
            &vault.secret_key,
        ] {
            assert!(!text.contains(private), "lookup data entered diagnostics");
        }
    }
}
