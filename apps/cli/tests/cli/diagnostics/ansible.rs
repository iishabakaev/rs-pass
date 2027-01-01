use super::*;

const ANSIBLE_PASSWORD: &str = "fixture-password-1";
const INLINE: &str =
    include_str!("../../../../../crates/devsecrets/tests/fixtures/ansible/inline.yaml");

#[test]
fn ansible_import_diagnostics_require_opt_in_and_reach_the_reviewed_report() {
    let vault = Vault::init();
    let dir = vault.dir.path();
    let logs = dir.join("logs");
    std::fs::create_dir(&logs).expect("log dir");
    let log = logs.join("rs-pass-cli.log");
    let input = dir.join("private-ansible-source.yaml");
    let output = dir.join("private-converted.yaml");
    let failed_output = dir.join("private-failed.yaml");
    let fixture = INLINE
        .replace("prod", "private-label")
        .replace("visible", "https://private-host/private-path");
    std::fs::write(&input, fixture).expect("Ansible fixture");
    let args = [
        "secrets",
        "import",
        "ansible-vault",
        arg(&input),
        "-o",
        arg(&output),
    ];
    vault
        .cmd(&args, &[ANSIBLE_PASSWORD])
        .env_remove("RS_PASS_LOG")
        .assert()
        .success()
        .stdout("")
        .stderr("");
    std::fs::remove_file(&output).expect("remove first output");
    logged(&vault, &log, &args, &[ANSIBLE_PASSWORD])
        .assert()
        .success();
    let plain = vault.out(&["secrets", "decrypt", arg(&output)], &[]);
    assert!(plain.contains("credential: \"123\""));
    assert!(plain.contains("https://private-host/private-path"));

    let failure = logged(
        &vault,
        &log,
        &[
            "secrets",
            "import",
            "ansible-vault",
            arg(&input),
            "-o",
            arg(&failed_output),
        ],
        &["private-wrong-password"],
    )
    .assert()
    .failure()
    .get_output()
    .clone();
    let code = "CLI-SECRETS-APP";
    assert!(stderr(&failure).contains(&format!("[{code}]")));
    assert!(!failed_output.exists());
    let captured = std::fs::read_to_string(&log).expect("log");
    let report = logged(&vault, &log, &["debug", "report"], &[])
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    let report = String::from_utf8(report).expect("UTF-8 report");
    for text in [&captured, &report] {
        assert_report_private(&vault, text, code);
    }
}

fn assert_report_private(vault: &Vault, text: &str, code: &str) {
    assert!(text.contains("rs_pass_devsecrets"));
    assert!(text.contains(code));
    for operation in ["ansible_import", "ansible_decrypt"] {
        let lines: Vec<_> = text
            .lines()
            .filter(|line| line.contains(&format!("operation=\"{operation}\"")))
            .collect();
        assert!(
            lines
                .iter()
                .any(|line| line.contains("DEBUG") && line.contains("succeeded"))
        );
        assert!(
            lines
                .iter()
                .any(|line| line.contains("WARN") && line.contains("cause=\"integrity\""))
        );
    }
    for private in [
        "private-",
        "credential",
        "credential: \"123\"",
        "TOKEN",
        "$ANSIBLE_VAULT",
        "!vault",
        "393838646634313634623935",
        ANSIBLE_PASSWORD,
        arg(vault.dir.path()),
        PASSWORD,
        &vault.secret_key,
    ] {
        assert!(!text.contains(private), "Ansible data entered diagnostics");
    }
}
