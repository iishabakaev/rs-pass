use std::path::{Path, PathBuf};

use predicates::prelude::*;

use crate::Vault;

const BITWARDEN: &str = r#"{
  "encrypted": false,
  "folders": [{ "id": "f1", "name": "Work" }],
  "items": [
    {
      "type": 1, "name": "Mail", "notes": null, "favorite": true, "folderId": "f1",
      "login": {
        "uris": [{ "match": null, "uri": "https://mail.example.com" }],
        "username": "alice", "password": "bw-secret-1", "totp": null
      }
    },
    { "type": 2, "name": "Memo", "notes": "note body", "secureNote": { "type": 0 } }
  ]
}"#;

const CHROME: &str = "name,url,username,password,note\n\
                      Shop,https://shop.example/login,bob,chrome-secret-2,\n";

const EXPORT_PASSWORD: &str = "quartz-meadow-ferry-oracle-47";

fn write(vault: &Vault, name: &str, text: &str) -> PathBuf {
    let path = vault.dir.path().join(name);
    std::fs::write(&path, text).expect("fixture");
    path
}

fn arg(path: &Path) -> &str {
    path.to_str().expect("utf-8 path")
}

fn count(vault: &Vault) -> usize {
    let listed = vault.out(&["list", "--json"], &[]);
    let rows: serde_json::Value = serde_json::from_str(&listed).expect("json");
    rows.as_array().map_or(0, Vec::len)
}

fn assert_private(path: &Path) {
    let file = std::fs::symlink_metadata(path).expect("exported file");
    assert!(file.is_file());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = file.permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
    }
}

#[test]
fn bitwarden_json_and_chrome_csv_are_detected_and_imported() {
    let vault = Vault::init();
    let bitwarden = write(&vault, "bitwarden.json", BITWARDEN);
    let chrome = write(&vault, "passwords.csv", CHROME);
    vault
        .cmd(&["import", arg(&bitwarden)], &[])
        .assert()
        .success()
        .stderr(predicate::str::contains(
            "Imported 2 items from Bitwarden JSON",
        ));
    vault
        .cmd(&["import", arg(&chrome)], &[])
        .assert()
        .success()
        .stderr(predicate::str::contains("Imported 1 items from Chrome CSV"));
    assert_eq!(count(&vault), 3);
    assert_eq!(
        vault.out(&["get", "Mail", "--field", "password"], &[]),
        "bw-secret-1\n"
    );
    assert_eq!(
        vault.out(&["get", "Shop", "--field", "password"], &[]),
        "chrome-secret-2\n"
    );
}

#[test]
fn dry_run_reports_without_changing_the_vault() {
    let vault = Vault::init();
    let bitwarden = write(&vault, "bitwarden.json", BITWARDEN);
    vault
        .cmd(&["import", arg(&bitwarden), "--dry-run"], &[])
        .assert()
        .success()
        .stderr(predicate::str::contains("Would import 2 items"));
    assert_eq!(count(&vault), 0);
}

#[test]
fn unknown_format_is_a_usage_error() {
    let vault = Vault::init();
    let junk = write(&vault, "junk.txt", "just some text\n");
    vault
        .cmd(&["import", arg(&junk)], &[])
        .assert()
        .code(2)
        .stderr(predicate::str::contains("--format"));
}

#[test]
fn native_export_round_trips_into_a_fresh_vault() {
    let source = Vault::init();
    let bitwarden = write(&source, "bitwarden.json", BITWARDEN);
    source
        .cmd(&["import", arg(&bitwarden)], &[])
        .assert()
        .success();
    let export = source.dir.path().join("vault.rspx");
    source
        .cmd(&["export", arg(&export)], &[EXPORT_PASSWORD])
        .assert()
        .success();
    assert_private(&export);
    source
        .cmd(&["export", arg(&export)], &[EXPORT_PASSWORD])
        .assert()
        .failure()
        .stderr(predicate::str::contains("already exists"));

    let target = Vault::init();
    target
        .cmd(&["import", arg(&export)], &["wrong-password"])
        .assert()
        .failure()
        .stderr(predicate::str::contains("wrong password"));
    target
        .cmd(&["import", arg(&export)], &[EXPORT_PASSWORD])
        .assert()
        .success()
        .stderr(predicate::str::contains("Imported 2 items"));
    assert_eq!(count(&target), 2);
    assert_eq!(
        target.out(&["get", "Mail", "--field", "password"], &[]),
        "bw-secret-1\n"
    );
    assert_eq!(
        target.out(&["get", "Memo", "--field", "body"], &[]),
        "note body\n"
    );
}

#[test]
fn csv_export_needs_yes_and_writes_a_private_plaintext_file() {
    let vault = Vault::init();
    let bitwarden = write(&vault, "bitwarden.json", BITWARDEN);
    vault
        .cmd(&["import", arg(&bitwarden)], &[])
        .assert()
        .success();
    let csv = vault.dir.path().join("export.csv");
    vault
        .cmd(&["export", arg(&csv), "--format", "csv"], &[])
        .assert()
        .code(2);
    assert!(!csv.exists());
    vault
        .cmd(&["export", arg(&csv), "--format", "csv", "--yes"], &[])
        .assert()
        .success()
        .stderr(predicate::str::contains("NOT encrypted"));
    assert_private(&csv);
    let text = std::fs::read_to_string(&csv).expect("csv");
    assert!(text.starts_with("type,title,username,password"));
    assert!(text.contains("bw-secret-1"));
}

#[test]
fn cxf_export_needs_yes_and_round_trips_into_a_fresh_vault() {
    let source = Vault::init();
    let bitwarden = write(&source, "bitwarden.json", BITWARDEN);
    source
        .cmd(&["import", arg(&bitwarden)], &[])
        .assert()
        .success();
    let cxf = source.dir.path().join("export.cxf.json");
    source
        .cmd(&["export", arg(&cxf), "--format", "cxf"], &[])
        .assert()
        .code(2);
    assert!(!cxf.exists());
    source
        .cmd(&["export", arg(&cxf), "--format", "cxf", "--yes"], &[])
        .assert()
        .success()
        .stderr(predicate::str::contains("CXF export is NOT encrypted"));
    assert_private(&cxf);

    let target = Vault::init();
    target
        .cmd(&["import", arg(&cxf)], &[])
        .assert()
        .success()
        .stderr(predicate::str::contains("Imported 2 items from CXF"));
    assert_eq!(
        target.out(&["get", "Mail", "--field", "password"], &[]),
        "bw-secret-1\n"
    );
    target
        .cmd(&["import", arg(&cxf), "--format", "cxf", "--dry-run"], &[])
        .assert()
        .success();
}

#[test]
fn second_import_previews_and_skips_duplicates() {
    let vault = Vault::init();
    let chrome = write(&vault, "chrome.csv", CHROME);
    vault.cmd(&["import", arg(&chrome)], &[]).assert().success();
    vault
        .cmd(&["import", arg(&chrome), "--dry-run"], &[])
        .assert()
        .success()
        .stderr(predicate::str::contains("duplicate: Shop"))
        .stderr(predicate::str::contains("1 login"))
        .stderr(predicate::str::contains("1 duplicates"));
    assert_eq!(count(&vault), 1);
    vault
        .cmd(&["import", arg(&chrome), "--skip-duplicates"], &[])
        .assert()
        .success()
        .stderr(predicate::str::contains("Imported 0 items"));
    assert_eq!(count(&vault), 1);
}
