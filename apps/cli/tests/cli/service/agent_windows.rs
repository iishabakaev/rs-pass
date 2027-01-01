//! Windows host-agent delivery; command fixtures never use an implicit shell.

mod snapshots;

use std::io::Write as _;
use std::time::Duration;

use rs_pass_model::{ItemKind, SecretText};
use rs_pass_vault::Scope;
use serde_json::json;

use super::{service_reads, setup};
use crate::bare;

const FIXTURE: &str = "cli::service::agent_windows::environment_child_fixture";
const FIXTURE_ENV: &str = "RS_PASS_AGENT_WINDOWS_FIXTURE";
const RECORD: &str = "AGENT_CHILD ";
const LITERAL: &str = "literal %PASSWORD% $PASSWORD & | < > ^ \"quotes\" \\tail\\ 雪";

// The same executable supplies the child without an extra build target or script interpreter.
#[test]
fn environment_child_fixture() {
    if std::env::var_os(FIXTURE_ENV).is_none() {
        return;
    }
    let args: Vec<_> = std::env::args().collect();
    let literal = args
        .windows(2)
        .find(|pair| pair[0] == "--skip")
        .map(|pair| pair[1].as_str());
    let record = json!({
        "password": std::env::var("PASSWORD").expect("password"),
        "username": std::env::var("USERNAME").expect("username"),
        "token_present": std::env::var_os("RS_PASS_SERVICE_TOKEN").is_some(),
        "inherited": std::env::var("INHERITED").expect("inherited variable"),
        "literal": literal,
    });
    let mut stdout = std::io::stdout().lock();
    writeln!(stdout, "{RECORD}{record}").expect("fixture output");
    stdout.flush().expect("fixture flush");
    std::process::exit(37);
}

#[test]
fn environment_delivery_preserves_values_arguments_and_exit_status_without_inheriting_token() {
    let mut setup = setup();
    let password = "quote\" slash\\ newline\n雪 %USERNAME% {{USERNAME}} $PASSWORD";
    let id = setup.a.list(Scope::Active).expect("rows")[0].id;
    let mut item = setup.a.get(id).expect("login");
    let ItemKind::Login(login) = &mut item.kind else {
        panic!("expected login");
    };
    login.password = Some(SecretText::from(password.to_owned()));
    setup.a.put(item).expect("update");
    setup.a.sync_now().expect("publish");
    let executable = std::env::current_exe().expect("integration executable");
    let result = bare()
        .args(["agent", "--token-file"])
        .arg(&setup.token)
        .arg("--env")
        .arg(format!(
            "PASSWORD=rs-pass://{}/CI%2FDeploy/password",
            setup.a.id()
        ))
        .arg("--env")
        .arg(format!(
            "USERNAME=rs-pass://{}/CI%2FDeploy/username",
            setup.a.id()
        ))
        .arg("--")
        .arg(executable)
        .args(["--exact", FIXTURE, "--nocapture", "--skip", LITERAL])
        .env(FIXTURE_ENV, "1")
        .env("password", "inherited-password")
        .env("INHERITED", "retained-variable")
        .env("rs_pass_service_token", "private-inherited-token")
        .env("RS_PASS_DATA_DIR", setup.dir.path().join("no-local-vault"))
        .env_remove("RS_PASS_LOG")
        .timeout(Duration::from_secs(20))
        .assert()
        .code(37)
        .get_output()
        .clone();
    let stdout = String::from_utf8(result.stdout).expect("UTF-8 output");
    let record = stdout
        .lines()
        .find_map(|line| line.split_once(RECORD).map(|(_, record)| record))
        .expect("child record");
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(record).expect("JSON record"),
        json!({
            "password": password,
            "username": "app",
            "token_present": false,
            "inherited": "retained-variable",
            "literal": LITERAL,
        })
    );
    assert_eq!(service_reads(&setup.a), 1, "one pull for both fields");
    assert_eq!(result.stderr, b"agent: ready\n");
    assert!(!setup.dir.path().join("no-local-vault").exists());
}

#[test]
fn duplicate_reserved_bindings_and_non_executables_fail_before_credentials() {
    let reference = "rs-pass://aaaa0000-0000-4000-8000-000000000000/private/password";
    let dir = tempfile::tempdir().expect("directory");
    let missing = dir.path().join("private-missing-token");
    for fields in [
        vec![
            format!("PASSWORD={reference}"),
            format!("password={reference}"),
        ],
        vec![format!("rs_pass_service_token={reference}")],
        vec![format!("Rs_Pass_Service_Token={reference}")],
    ] {
        let mut command = bare();
        command.args(["agent", "--token-file"]).arg(&missing);
        for field in fields {
            command.args(["--env", &field]);
        }
        command
            .args(["--", "private-unstarted.exe"])
            .assert()
            .code(2)
            .stdout("");
    }
    for program in [
        "private-unstarted",
        "private-unstarted.cmd",
        "private-unstarted.bat",
        "private-unstarted.exe.",
        "private-unstarted.exe ",
    ] {
        bare()
            .args(["agent", "--token-file"])
            .arg(&missing)
            .args(["--env", &format!("PASSWORD={reference}"), "--", program])
            .assert()
            .code(2)
            .stdout("");
    }
}
