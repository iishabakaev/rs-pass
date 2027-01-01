use predicates::prelude::*;

use crate::{PASSWORD, Vault, bare};

#[test]
fn activity_and_travel_share_the_cli_profile_without_losing_local_changes() {
    let profile = Vault::init();
    let run = |args: &[&str], lines: &[&str]| {
        let mut stdin = format!("{PASSWORD}\n{}\n", profile.secret_key);
        stdin.push_str(&lines.join("\n"));
        stdin.push('\n');
        let mut cmd = bare();
        cmd.env("RS_PASS_DATA_DIR", profile.dir.path());
        cmd.args(["--password-stdin", "--no-keystore"])
            .args(args)
            .write_stdin(stdin);
        cmd
    };
    let work = run(&["vault", "create", "--name", "Work"], &[])
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    let work = std::str::from_utf8(&work).expect("vault id").trim();
    let path = profile
        .dir
        .path()
        .join("vaults")
        .join(format!("{work}.rspass"));
    let hidden = run(
        &[
            "--vault",
            work,
            "add",
            "login",
            "--title",
            "Synthetic item",
            "--username",
            "synthetic-user",
            "--url",
            "https://example.test",
        ],
        &["synthetic-password"],
    )
    .assert()
    .success()
    .get_output()
    .stdout
    .clone();
    let id = std::str::from_utf8(&hidden).expect("item id").trim();
    run(&["--vault", work, "get", id, "--field", "password"], &[])
        .assert()
        .success()
        .stdout("synthetic-password\n");

    let activity = run(&["--vault", work, "vault", "activity", "--json"], &[])
        .assert()
        .success();
    let text = std::str::from_utf8(&activity.get_output().stdout).expect("UTF-8");
    assert_private_activity(text, id);

    run(&["vault", "travel", "enable", "Work"], &[])
        .assert()
        .success();
    run(&["vault", "travel", "status"], &[])
        .assert()
        .success()
        .stdout("active\n");
    run(&["vault", "list"], &[])
        .assert()
        .success()
        .stdout(predicate::str::contains(work).not());
    run(&["--vault", "Work", "get", id], &[]).assert().failure();
    run(&["--vault", path.to_str().expect("path"), "get", id], &[])
        .assert()
        .failure()
        .stderr(predicate::str::contains("unavailable in travel mode"));
    run(&["vault", "travel", "disable"], &[]).assert().success();
    run(&["vault", "travel", "status"], &[])
        .assert()
        .success()
        .stdout("inactive\n");
    run(&["--vault", "Work", "get", id, "--field", "password"], &[])
        .assert()
        .success()
        .stdout("synthetic-password\n");

    run(&["vault", "travel", "enable", "Personal", "Work"], &[])
        .assert()
        .success();
    run(&["vault", "list", "--json"], &[])
        .assert()
        .success()
        .stdout("[]\n");
    run(&["sync", "status", "--all", "--json"], &[])
        .assert()
        .success()
        .stdout("[]\n");
    run(&["list"], &[])
        .assert()
        .failure()
        .stderr(predicate::str::contains("unavailable in travel mode"));
    run(&["vault", "travel", "disable"], &[]).assert().success();
    run(&["--vault", "Work", "get", id, "--field", "password"], &[])
        .assert()
        .success()
        .stdout("synthetic-password\n");
}

fn assert_private_activity(text: &str, item_id: &str) {
    let rows: serde_json::Value = serde_json::from_str(text).expect("JSON");
    assert_eq!(rows[0]["action"], "read");
    assert_eq!(rows[1]["action"], "created");
    assert_eq!(rows[0]["item_id"], item_id);
    assert_eq!(rows[0]["source"], "cli");
    assert!(!text.contains("synthetic"));
}
