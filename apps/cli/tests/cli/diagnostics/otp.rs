use super::*;

const OTP_TITLE: &str = "Private OTP enrollment";
const SEED: &str = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
const ACCOUNT: &str = "private.otp.account@example.test";
const URI: &str = "otpauth://totp/Private:private.otp.account@example.test?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&digits=8&issuer=Private";

#[test]
fn setup_events_are_opt_in_and_reach_the_report_without_seeds_labels_or_codes() {
    let vault = Vault::init();
    let dir = vault.dir.path();
    let add = ["add", "totp", "--title", OTP_TITLE, "--otpauth", URI];
    vault
        .cmd(&add, &[])
        .env_remove("RS_PASS_LOG")
        .assert()
        .success()
        .stderr("");
    let logs = dir.join("logs");
    std::fs::create_dir(&logs).expect("log dir");
    let log = logs.join("rs-pass-cli.log");
    let output = logged(&vault, &log, &add, &[])
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    let id = String::from_utf8(output).expect("item id");
    logged(&vault, &log, &["totp", id.trim(), "--at", "59"], &[])
        .assert()
        .success()
        .stdout("94287082\n")
        .stderr("1s remaining\n");
    let invalid = format!("{ACCOUNT} not base32!");
    logged(
        &vault,
        &log,
        &["add", "totp", "--title", OTP_TITLE, "--otpauth", &invalid],
        &[],
    )
    .assert()
    .code(1)
    .stdout("")
    .stderr(predicate::str::contains("[CLI-ADD-APP]"));
    logged(
        &vault,
        &log,
        &["totp", "otpauth://private-invalid-otp"],
        &[],
    )
    .assert()
    .code(1)
    .stdout("")
    .stderr(predicate::str::contains("[CLI-TOTP-APP]"));
    let report = logged(&vault, &log, &["debug", "report"], &[])
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    let report = String::from_utf8(report).expect("UTF-8 report");
    let captured = std::fs::read_to_string(&log).expect("log");
    for text in [&captured, &report] {
        assert_otp_events(text);
        for code in ["CLI-ADD-APP", "CLI-TOTP-APP"] {
            assert_eq!(text.matches(&format!("code={code}")).count(), 1);
        }
        for private in [
            SEED,
            ACCOUNT,
            URI,
            OTP_TITLE,
            "94287082",
            "1s remaining",
            "otpauth://private-invalid-otp",
            &invalid,
            PASSWORD,
            &vault.secret_key,
            arg(dir),
        ] {
            assert!(!text.contains(private), "OTP data entered diagnostics");
        }
    }
}

fn assert_otp_events(text: &str) {
    let events: Vec<_> = text
        .lines()
        .filter(|line| line.contains("rs_pass_otp::"))
        .collect();
    let expected = [
        ("normalize", "started", None),
        ("normalize", "succeeded", None),
        ("parse_uri", "started", None),
        ("parse_uri", "succeeded", None),
        ("normalize", "started", None),
        ("normalize", "failed", Some("invalid_secret")),
    ];
    assert_eq!(events.len(), expected.len());
    for (event, (operation, outcome, cause)) in events.iter().zip(expected) {
        let (prefix, fields) = event
            .split_once("rs_pass_otp::operation_log: ")
            .expect("OTP target");
        assert!(
            prefix
                .trim_end()
                .ends_with(if cause.is_some() { "WARN" } else { "DEBUG" })
        );
        let cause = cause.map_or_else(String::new, |c| format!(" cause=\"{c}\""));
        assert_eq!(
            fields,
            format!("OTP operation {outcome} operation=\"{operation}\"{cause}")
        );
    }
}
