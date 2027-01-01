use super::*;

const SHARED_NAME: &str = "private-shared-lifecycle-name";

#[test]
fn join_and_recreate_events_require_opt_in_and_reach_reports_without_account_data() {
    let (owner, member) = (Vault::init(), Vault::init());
    let folder = owner.dir.path().join("private-shared-folder");
    owner.out(&["add", "login", "--title", TITLE], &[ITEM_PASSWORD]);
    owner.out(&["sync", "attach", arg(&folder)], &[]);
    let join = ["vault", "join", arg(&folder), "--name", SHARED_NAME];
    let quiet = member
        .cmd(&join, &[])
        .env("RS_PASS_DATA_DIR", member.dir.path())
        .env_remove("RS_PASS_LOG")
        .assert()
        .code(1)
        .get_output()
        .clone();
    assert!(!stderr(&quiet).contains("membership operation"));
    assert!(!stderr(&quiet).contains("rs_pass_vault"));
    let member_log = log_path(&member);
    let join_code = "CLI-VAULT-VAULT-NOTMEMBER";
    logged(&member, &member_log, &join, &[])
        .assert()
        .code(1)
        .stdout("")
        .stderr(predicate::str::contains(format!("[{join_code}]")));
    let (key, number) = invite(&owner, &member);
    logged(&member, &member_log, &join, &[])
        .assert()
        .success()
        .stdout("");

    let owner_log = log_path(&owner);
    let replacement = owner.dir.path().join("private-replacement-folder");
    let recreate = ["vault", "recreate", "--yes", "--folder", arg(&replacement)];
    logged(&owner, &owner_log, &recreate, &[])
        .assert()
        .success()
        .stderr(predicate::str::contains("recreated with 1 item(s)"));
    let recreate_code = "CLI-VAULT-VAULT-READONLY";
    logged(&owner, &owner_log, &recreate, &[])
        .assert()
        .code(1)
        .stdout("")
        .stderr(predicate::str::contains(format!("[{recreate_code}]")));
    let owner_events = [
        ("recreate", "started", None),
        ("share", "started", None),
        ("share", "succeeded", None),
        ("recreate", "succeeded", None),
        ("recreate", "started", None),
        ("recreate", "failed", Some("read_only")),
    ];
    let member_events = [
        ("join_shared", "started", None),
        ("join_shared", "failed", Some("not_member")),
        ("join_shared", "started", None),
        ("join_shared", "succeeded", None),
    ];
    for (vault, log, code, events) in [
        (&owner, &owner_log, recreate_code, &owner_events[..]),
        (&member, &member_log, join_code, &member_events[..]),
    ] {
        assert_report(
            vault,
            log,
            code,
            events,
            &[
                PASSWORD,
                ITEM_PASSWORD,
                TITLE,
                SHARED_NAME,
                &key,
                &number,
                &owner.secret_key,
                &member.secret_key,
                arg(owner.dir.path()),
                arg(member.dir.path()),
            ],
        );
    }
}

fn assert_report(
    vault: &Vault,
    log: &Path,
    code: &str,
    events: &[(&str, &str, Option<&str>)],
    forbidden: &[&str],
) {
    let report = logged(vault, log, &["debug", "report"], &[])
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    let report = String::from_utf8(report).expect("report");
    let captured = std::fs::read_to_string(log).expect("log");
    for text in [&captured, &report] {
        assert_events(text, events);
        assert!(text.contains(code));
        for private in forbidden {
            assert!(!text.contains(private), "account data entered diagnostics");
        }
    }
}

fn log_path(vault: &Vault) -> std::path::PathBuf {
    let logs = vault.dir.path().join("logs");
    std::fs::create_dir(&logs).expect("log dir");
    logs.join("rs-pass-cli.log")
}

fn invite(owner: &Vault, member: &Vault) -> (String, String) {
    use rs_pass_crypto::SecretKey;
    use secrecy::SecretString;

    let password = SecretString::from(PASSWORD);
    let open = |vault: &Vault| {
        rs_pass_vault::Vault::unlock(
            &vault.path,
            &password,
            &SecretKey::parse(&vault.secret_key).expect("Secret Key"),
        )
        .expect("unlock")
    };
    let mut owner = open(owner);
    let key = open(member).member_key();
    owner
        .share(key.clone(), rs_pass_vault::Role::Editor)
        .expect("share");
    owner.sync_now().expect("publish invitation");
    (key.to_text(), key.safety_number())
}

fn assert_events(text: &str, expected: &[(&str, &str, Option<&str>)]) {
    let events: Vec<_> = text
        .lines()
        .filter(|line| line.contains("membership operation"))
        .collect();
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
