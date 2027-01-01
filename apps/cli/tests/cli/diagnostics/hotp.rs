use super::*;

const URI: &str = "otpauth://hotp/Private:private.hotp@example.test?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&counter=0&issuer=Private";
const LABEL: &str = "Private missing OTP field";

#[test]
fn authority_transfer_refusal_keeps_a_safe_code_in_the_reviewed_report() {
    const DESTINATION: &str = "00000000-0000-4000-8000-000000000001";
    let vault = Vault::init();
    vault.out(&["add", "totp", "--title", TITLE, "--otpauth", URI], &[]);
    let logs = vault.dir.path().join("logs");
    std::fs::create_dir(&logs).expect("log dir");
    let log = logs.join("rs-pass-cli.log");
    let code = "CLI-TOTP-VAULT-HOTPDESTINATION";
    logged(
        &vault,
        &log,
        &["hotp", TITLE, "--transfer-to", DESTINATION],
        &[],
    )
    .assert()
    .code(1)
    .stdout("")
    .stderr(predicate::str::contains(format!("[{code}]")));
    let output = logged(&vault, &log, &["debug", "report"], &[])
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    let report = String::from_utf8(output).expect("report");
    let captured = std::fs::read_to_string(log).expect("log");
    for text in [&captured, &report] {
        assert_eq!(text.matches(code).count(), 1);
        assert!(text.contains("HOTP authority transfer failed cause=\"hotp_destination\""));
        assert!(!text.contains("HOTP authority transfer completed"));
        for value in [
            URI,
            TITLE,
            DESTINATION,
            PASSWORD,
            &vault.secret_key,
            arg(vault.dir.path()),
        ] {
            assert!(
                !text.contains(value),
                "private transfer input entered diagnostics"
            );
        }
    }
    assert_eq!(vault.out(&["hotp", TITLE, "--consume"], &[]), "755224\n");
}

#[test]
fn consumption_events_are_opt_in_and_reach_the_report_without_codes_or_item_data() {
    let vault = Vault::init();
    vault.out(&["add", "totp", "--title", TITLE, "--otpauth", URI], &[]);
    vault
        .cmd(&["hotp", TITLE, "--consume"], &[])
        .env_remove("RS_PASS_LOG")
        .assert()
        .success()
        .stdout("755224\n")
        .stderr("");
    let logs = vault.dir.path().join("logs");
    std::fs::create_dir(&logs).expect("log dir");
    let log = logs.join("rs-pass-cli.log");
    logged(&vault, &log, &["hotp", TITLE, "--consume"], &[])
        .assert()
        .success()
        .stdout("287082\n");
    logged(
        &vault,
        &log,
        &["hotp", TITLE, "--consume", "--custom-field", LABEL],
        &[],
    )
    .assert()
    .code(1)
    .stdout("")
    .stderr(predicate::str::contains("[CLI-TOTP-VAULT]"));
    let report = logged(&vault, &log, &["debug", "report"], &[])
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    let report = String::from_utf8(report).expect("UTF-8 report");
    let captured = std::fs::read_to_string(&log).expect("log");
    for text in [&captured, &report] {
        assert_events(text);
        assert_eq!(text.matches("code=CLI-TOTP-VAULT").count(), 1);
        for private in [
            URI,
            "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ",
            "private.hotp@example.test",
            TITLE,
            LABEL,
            "755224",
            "287082",
            "counter=",
            PASSWORD,
            &vault.secret_key,
            arg(vault.dir.path()),
        ] {
            assert!(!text.contains(private), "HOTP data entered diagnostics");
        }
    }
    assert_eq!(vault.out(&["hotp", TITLE, "--consume"], &[]), "359152\n");
}

fn assert_events(text: &str) {
    let events: Vec<_> = text
        .lines()
        .filter_map(|line| line.split_once("rs_pass_vault::hotp: "))
        .collect();
    let expected = [
        ("DEBUG", "HOTP consumption started selection=\"builtin\""),
        ("DEBUG", "HOTP consumption succeeded selection=\"builtin\""),
        ("DEBUG", "HOTP consumption started selection=\"custom\""),
        (
            "WARN",
            "HOTP consumption failed selection=\"custom\" cause=\"no_hotp\"",
        ),
    ];
    assert_eq!(events.len(), expected.len(), "{text}");
    for ((prefix, fields), (level, expected)) in events.into_iter().zip(expected) {
        assert!(prefix.trim_end().ends_with(level));
        assert_eq!(fields, expected);
    }
}
