//! What commands print: JSON schema, tables, history, completions.

use predicates::prelude::*;

use crate::Vault;

const SECRET: &str = "hunter2-Secret!";

fn json(vault: &Vault, args: &[&str]) -> serde_json::Value {
    serde_json::from_str(&vault.out(args, &[])).expect("json")
}

#[test]
fn search_and_json_detail_keep_secrets_masked() {
    let vault = Vault::init();
    vault.out(
        &["add", "login", "--title", "GitHub", "--username", "alice"],
        &[SECRET],
    );
    vault.out(&["add", "note", "--title", "Recipes"], &["soup"]);
    let found = vault.out(&["search", "git"], &[]);
    assert!(found.contains("GitHub") && !found.contains("Recipes"));

    let detail = json(&vault, &["get", "GitHub", "--json"]);
    assert_eq!(detail["fields"]["password"], serde_json::Value::Null);
    assert!(!detail.to_string().contains(SECRET));
    let revealed = json(&vault, &["get", "GitHub", "--json", "--reveal"]);
    assert_eq!(revealed["fields"]["password"], SECRET);
}

#[test]
fn json_schema_is_typed() {
    let vault = Vault::init();
    let add = [
        "add",
        "login",
        "--title",
        "GitHub",
        "--username",
        "alice",
        "--url",
        "https://github.com",
        "--url",
        "https://gist.github.com::host",
        "--tag",
        "dev",
        "--tag",
        "work",
    ];
    vault.out(&add, &[SECRET]);

    let detail = json(&vault, &["get", "GitHub", "--json"]);
    let fields = &detail["fields"];
    assert_eq!(fields["tags"], serde_json::json!(["dev", "work"]));
    assert_eq!(
        fields["urls"],
        serde_json::json!([
            {"url": "https://github.com", "rule": "domain"},
            {"url": "https://gist.github.com", "rule": "host"},
        ])
    );
    assert_eq!(fields["username"], "alice");
    assert_eq!(detail["passkeys"], serde_json::json!([]));
    assert!(fields.get("notes").is_none(), "empty fields are left out");

    let one = json(&vault, &["get", "GitHub", "--field", "username", "--json"]);
    assert_eq!(
        one,
        serde_json::json!({"name": "username", "value": "alice"})
    );

    let rows = json(&vault, &["list", "--json"]);
    assert_eq!(rows[0]["urls"], fields["urls"]);
    assert_eq!(rows[0]["tags"], fields["tags"]);

    vault.out(&["edit", "GitHub", "--username", "bob"], &[]);
    let history = json(&vault, &["history", "GitHub", "--json"]);
    assert_eq!(history[0]["title"], "GitHub");
    assert!(
        history[0]["revision"]
            .as_str()
            .is_some_and(|r| r.contains('.'))
    );

    let settings = json(&vault, &["settings", "get", "--json"]);
    assert_eq!(settings["clipboard-clear"], 30);
    assert_eq!(settings["default-url-rule"], "domain");
    let one = json(&vault, &["settings", "get", "auto-lock", "--json"]);
    assert_eq!(one, serde_json::json!({"auto-lock": 15}));
}

#[test]
fn search_filters_match_list() {
    let vault = Vault::init();
    vault.out(
        &[
            "add", "login", "--title", "GitHub", "--tag", "dev", "--tag", "work",
        ],
        &[SECRET],
    );
    vault.out(
        &["add", "note", "--title", "Git notes", "--tag", "dev"],
        &["x"],
    );
    vault.out(&["duplicate", "GitHub"], &[]);
    vault.out(&["rm", "Copy of GitHub"], &[]);
    let titles = |args: &[&str]| -> Vec<String> {
        json(&vault, args)
            .as_array()
            .expect("rows")
            .iter()
            .map(|r| r["title"].as_str().unwrap_or_default().to_owned())
            .collect()
    };
    assert_eq!(
        titles(&["search", "git", "--trash", "--json"]),
        ["Copy of GitHub"]
    );
    assert_eq!(
        titles(&["search", "git", "--kind", "note", "--json"]),
        ["Git notes"]
    );
    assert_eq!(
        titles(&["list", "--tag", "dev", "--tag", "work", "--json"]),
        ["GitHub"]
    );
}

#[test]
fn table_aligns_wide_titles() {
    let vault = Vault::init();
    for (title, user) in [("日本語メモ 🎉", "alice"), ("GitHub", "bob")] {
        vault.out(
            &["add", "login", "--title", title, "--username", user],
            &[SECRET],
        );
    }
    let list = vault.out(&["list"], &[]);
    let column = |line: &str, cell: &str| {
        line.find(cell)
            .map(|at| unicode_width::UnicodeWidthStr::width(&line[..at]))
    };
    let mut lines = list.lines();
    let header = column(lines.next().expect("header"), "USERNAME");
    let starts: Vec<_> = lines
        .map(|l| column(l, "alice").or_else(|| column(l, "bob")))
        .collect();
    assert_eq!(starts.len(), 2, "{list}");
    assert!(starts.iter().all(|s| *s == header && s.is_some()), "{list}");
}

#[test]
fn history_shows_dates_and_changes() {
    let vault = Vault::init();
    vault.out(
        &["add", "login", "--title", "GitHub", "--username", "alice"],
        &[SECRET],
    );
    vault.out(&["edit", "GitHub", "--username", "bob"], &[]);
    vault.out(
        &["edit", "GitHub", "--secret", "password"],
        &["new-secret-77"],
    );

    let history = json(&vault, &["history", "GitHub", "--json"]);
    assert_eq!(history[0]["changed"], serde_json::json!(["password"]));
    assert_eq!(history[1]["changed"], serde_json::json!(["username"]));
    assert_eq!(history[0]["this_device"], true);

    let text = vault.out(&["history", "GitHub"], &[]);
    let mut lines = text.lines();
    assert!(
        lines.next().is_some_and(|l| l.starts_with("REVISION")),
        "{text}"
    );
    let date = predicate::str::is_match(r"  \d{4}-\d\d-\d\dT\d\d:\d\d:\d\d[+-]\d\d:\d\d  ")
        .expect("regex");
    assert!(lines.all(|l| date.eval(l) && l.contains('*')), "{text}");
    assert!(!text.contains(SECRET) && !text.contains("new-secret-77"));
}

#[test]
fn completions_print_a_script() {
    // No vault and no stdin: neither command unlocks anything.
    crate::bare()
        .args(["--vault", "/nonexistent/vault.rspass", "completions", "zsh"])
        .assert()
        .success()
        .stdout(predicate::str::starts_with("#compdef rs-pass\n"));
    crate::bare()
        .args(["completions", "fish"])
        .assert()
        .success()
        .stdout(predicate::str::contains("complete -c rs-pass"));
    crate::bare()
        .arg("man")
        .assert()
        .success()
        .stdout(predicate::str::starts_with(".ie").and(predicate::str::contains(".TH rs-pass 1")));
    crate::bare().args(["completions", "tcsh"]).assert().code(2);
}
