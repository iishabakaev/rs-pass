use super::*;

#[test]
fn conversion_events_reach_the_reviewed_report_without_import_or_export_data() {
    let vault = Vault::init();
    let dir = vault.dir.path();
    let logs = dir.join("logs");
    std::fs::create_dir(&logs).expect("log dir");
    let log = logs.join("rs-pass-cli.log");
    let source = dir.join("private-source.csv");
    let output = dir.join("private-export.csv");
    let malformed = dir.join("private-malformed.json");
    std::fs::write(
        &source,
        "name,url,username,password,private-label\nprivate-title,https://private.example,private-user,private-password,private-custom\n",
    )
    .expect("CSV fixture");
    std::fs::write(&malformed, "{private-parser-payload").expect("malformed fixture");

    let args = ["import", arg(&source), "--format", "chrome-csv"];
    let default = vault
        .cmd(&args, &[])
        .env_remove("RS_PASS_LOG")
        .assert()
        .success()
        .get_output()
        .clone();
    assert!(!stderr(&default).contains("conversion"));
    assert!(!stderr(&default).contains("rs_pass_import_export"));
    logged(
        &vault,
        &log,
        &[
            "import",
            arg(&source),
            "--format",
            "chrome-csv",
            "--dry-run",
        ],
        &[],
    )
    .assert()
    .success();
    logged(
        &vault,
        &log,
        &["export", arg(&output), "--format", "csv", "--yes"],
        &[],
    )
    .assert()
    .success();
    let failed = logged(
        &vault,
        &log,
        &["import", arg(&malformed), "--format", "bitwarden-json"],
        &[],
    )
    .assert()
    .failure()
    .get_output()
    .clone();
    let code = "CLI-IMPORT-FILE-PARSE";
    assert!(stderr(&failed).contains(&format!("[{code}]")));
    let report = logged(&vault, &log, &["debug", "report"], &[])
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    let report = String::from_utf8(report).expect("UTF-8 report");
    let captured = std::fs::read_to_string(&log).expect("log");
    for text in [&captured, &report] {
        for event in [
            "rs_pass_import_export",
            "conversion succeeded",
            "conversion failed",
            "operation=\"import\"",
            "operation=\"export\"",
            "format=ChromeCsv",
            "format=RsPassCsv",
            "cause=\"parse\"",
            code,
        ] {
            assert!(text.contains(event), "missing event {event}");
        }
        for private in [
            "private-",
            "private.example",
            arg(dir),
            PASSWORD,
            &vault.secret_key,
        ] {
            assert!(
                !text.contains(private),
                "protected fixture entered diagnostics"
            );
        }
    }
}
