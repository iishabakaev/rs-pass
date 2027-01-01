use rs_pass_crypto::UserKeyset;
use rs_pass_vault::MemberKey;

use super::*;

#[test]
fn membership_events_require_opt_in_and_reach_reports_without_member_data() {
    let vault = Vault::init();
    let member = MemberKey {
        user_id: [27; 16],
        public: UserKeyset::generate()
            .expect("member keys")
            .public_key()
            .expect("public keys"),
    };
    let key = member.to_text();
    let number = member.safety_number();
    let share = [
        "vault",
        "share",
        "--member",
        &key,
        "--safety-number",
        &number,
    ];
    let quiet = vault
        .cmd(&share, &[])
        .env_remove("RS_PASS_LOG")
        .assert()
        .success()
        .stdout("")
        .get_output()
        .clone();
    assert!(!stderr(&quiet).contains("membership operation"));
    assert!(!stderr(&quiet).contains("rs_pass_vault"));

    let logs = vault.dir.path().join("logs");
    std::fs::create_dir(&logs).expect("log dir");
    let log = logs.join("rs-pass-cli.log");
    for args in [
        &share[..],
        &["vault", "set-role", &number, "viewer"],
        &["vault", "remove-member", &number, "--yes"],
    ] {
        logged(&vault, &log, args, &[])
            .assert()
            .success()
            .stdout("");
    }
    let code = "CLI-VAULT-VAULT-NOTMEMBER";
    logged(&vault, &log, &["vault", "leave"], &[])
        .assert()
        .code(1)
        .stdout("")
        .stderr(predicate::str::contains(format!("[{code}]")));
    let report = logged(&vault, &log, &["debug", "report"], &[])
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    let report = String::from_utf8(report).expect("report");
    let captured = std::fs::read_to_string(log).expect("log");
    for text in [&captured, &report] {
        assert_membership_events(text);
        assert!(text.contains(code));
        for private in [
            PASSWORD,
            &vault.secret_key,
            &key,
            &number,
            arg(vault.dir.path()),
        ] {
            assert!(
                !text.contains(private),
                "membership data entered diagnostics"
            );
        }
    }
}

fn assert_membership_events(text: &str) {
    let events: Vec<_> = text
        .lines()
        .filter(|line| line.contains("membership operation"))
        .collect();
    let expected = [
        ("share", "started", None),
        ("share", "succeeded", None),
        ("set_member_role", "started", None),
        ("set_member_role", "succeeded", None),
        ("remove_member", "started", None),
        ("remove_member", "succeeded", None),
        ("leave", "started", None),
        ("leave", "failed", Some("not_member")),
    ];
    assert_eq!(events.len(), expected.len());
    for (event, (operation, outcome, cause)) in events.iter().zip(expected) {
        let (prefix, fields) = event
            .split_once("rs_pass_vault::members::operation_log: ")
            .expect("membership target");
        assert!(
            prefix
                .trim_end()
                .ends_with(if cause.is_some() { "WARN" } else { "DEBUG" })
        );
        let cause = cause.map_or_else(String::new, |c| format!(" cause=\"{c}\""));
        assert_eq!(
            fields,
            format!("membership operation {outcome} operation=\"{operation}\"{cause}")
        );
    }
}
