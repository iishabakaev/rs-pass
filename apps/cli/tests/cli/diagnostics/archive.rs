//! CLI archive delivery keeps the collected report, privacy and private-file boundaries.

use std::io::Read as _;
use std::path::Path;

use predicates::prelude::*;

use super::{ITEM_PASSWORD, PASSWORD, TITLE, URL_HOST, USERNAME, Vault, arg, logged, stderr};

#[test]
fn zip_saves_the_printed_report_with_inline_logs_and_no_item_data() {
    let vault = Vault::init();
    let logs = vault.dir.path().join("logs");
    std::fs::create_dir(&logs).expect("logs");
    let log = logs.join("rs-pass-cli.log");
    logged(
        &vault,
        &log,
        &[
            "add",
            "login",
            "--title",
            TITLE,
            "--username",
            USERNAME,
            "--url",
            &format!("https://{URL_HOST}/login"),
        ],
        &[ITEM_PASSWORD],
    )
    .assert()
    .success();
    logged(&vault, &log, &["get", "missing-login"], &[])
        .assert()
        .code(1);
    let path = vault.dir.path().join("diagnostics.zip");
    let output = logged(&vault, &log, &zip_args(&path), &[])
        .assert()
        .success()
        .get_output()
        .clone();
    let report = archived_report(&path, &output);
    assert!(report.contains("items: login 1"), "{report}");
    assert!(report.contains("== rs-pass-cli.log"), "{report}");
    assert!(report.contains("CLI-GET-APP"), "{report}");
    for value in [
        PASSWORD,
        &vault.secret_key,
        &vault.secret_key.replace('-', ""),
        TITLE,
        USERNAME,
        ITEM_PASSWORD,
        URL_HOST,
        arg(vault.dir.path()),
    ] {
        assert!(!report.contains(value), "report holds {value:?}");
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = std::fs::metadata(&path)
            .expect("metadata")
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600);
    }
    let bytes = std::fs::read(&path).expect("archive");
    let refused = logged(&vault, &log, &zip_args(&path), &[])
        .assert()
        .code(1)
        .get_output()
        .clone();
    assert!(stderr(&refused).contains("[CLI-DEBUG-IO-EXISTS]"));
    assert!(!stderr(&refused).contains("saved to"));
    assert_eq!(std::fs::read(path).expect("unchanged"), bytes);
}

#[test]
fn zip_remains_available_without_a_vault_or_after_a_failed_unlock() {
    let vault = Vault::init();
    for (name, source, reason) in [
        ("absent", vault.dir.path().join("absent.rspass"), "no vault"),
        ("locked", vault.path.clone(), "CLI-UNLOCK-VAULT-PASSWORD"),
    ] {
        let path = vault.dir.path().join(format!("{name}.zip"));
        let output = crate::bare()
            .args(["--password-stdin", "--no-keystore", "--vault", arg(&source)])
            .args(zip_args(&path))
            .env("RS_PASS_DATA_DIR", vault.dir.path())
            .write_stdin(format!("wrong-{PASSWORD}\n{}\n", vault.secret_key))
            .assert()
            .success()
            .get_output()
            .clone();
        let report = archived_report(&path, &output);
        assert!(
            report.contains(&format!("items: not counted ({reason})")),
            "{report}"
        );
        assert!(!report.contains(PASSWORD));
        assert!(!report.contains(&vault.secret_key));
    }
}

#[test]
fn zip_requires_a_file_and_failed_creation_has_no_success_message() {
    let vault = Vault::init();
    vault
        .cmd(&["debug", "report", "--format", "zip"], &[])
        .assert()
        .code(2)
        .stdout("")
        .stderr(predicate::str::contains("--output"));
    let path = vault.dir.path().join("missing").join("report.zip");
    vault
        .cmd(&zip_args(&path), &[])
        .env("RS_PASS_DATA_DIR", vault.dir.path())
        .assert()
        .code(1)
        .stderr(predicate::str::contains("[CLI-DEBUG-IO-NOTFOUND]"))
        .stderr(predicate::str::contains("saved to").not());
    assert!(!path.exists());
    #[cfg(unix)]
    {
        let target = vault.dir.path().join("existing.txt");
        std::fs::write(&target, "keep me").expect("target");
        let link = vault.dir.path().join("link.zip");
        std::os::unix::fs::symlink(&target, &link).expect("link");
        vault
            .cmd(&zip_args(&link), &[])
            .env("RS_PASS_DATA_DIR", vault.dir.path())
            .assert()
            .code(1)
            .stderr(predicate::str::contains("[CLI-DEBUG-IO-EXISTS]"));
        assert_eq!(std::fs::read_to_string(target).expect("target"), "keep me");
        assert!(link.is_symlink());
    }
}

fn zip_args(path: &Path) -> [&str; 6] {
    ["debug", "report", "--output", arg(path), "--format", "zip"]
}

fn archived_report(path: &Path, output: &std::process::Output) -> String {
    let mut zip = zip::ZipArchive::new(std::fs::File::open(path).expect("file")).expect("zip");
    assert_eq!(zip.len(), 1);
    let mut entry = zip.by_name("report.txt").expect("report.txt");
    let mut report = String::new();
    entry.read_to_string(&mut report).expect("UTF-8 report");
    // outln! adds one terminal newline to the same rendered text saved in either format.
    assert_eq!(output.stdout, format!("{report}\n").as_bytes());
    assert!(stderr(output).contains("saved to"));
    report
}
