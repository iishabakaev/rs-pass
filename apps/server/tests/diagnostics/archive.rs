//! Archive delivery preserves the server's printed snapshot and private-file boundary.

use std::io::Read as _;
use std::path::Path;

use rusqlite::Connection;

use super::{command, config};

#[test]
fn zip_saves_exact_stdout_with_safe_logs_without_migrating_database() -> anyhow::Result<()> {
    let dir = tempfile::tempdir()?;
    let database_path = dir.path().join("private.sqlite3");
    let database = Connection::open(&database_path)?;
    database.execute_batch(
        "PRAGMA journal_mode=WAL; PRAGMA wal_autocheckpoint=0;
         CREATE TABLE sentinel(value TEXT); INSERT INTO sentinel VALUES ('private-db-value');
         PRAGMA user_version=2;",
    )?;
    let config = config(
        dir.path(),
        &format!("sqlite://{}", database_path.display()),
        "listen = '192.0.2.37:31299'\nregistration_token = 'private-registration-token'\n\
         admin_token = 'private-admin-token-0123456789abcdef'\n",
    )?;
    let log = dir.path().join("private.log");
    std::fs::write(
        &log,
        concat!(
            "{\"level\":\"ERROR\",\"fields\":{\"status\":500,",
            "\"code\":\"SRV-SYNC-SRV-INTERNAL\",\"message\":\"private-log-message\",",
            "\"token\":\"private-token\",\"url\":\"https://private.example\"}}\n",
            "{\"level\":\"WARN\",\"fields\":{\"code\":\"SRV-DEBUG-REPORT-WRITE\"}}\n",
            "{\"level\":\"WARN\",\"fields\":{\"code\":\"SRV-SYNC-SRV-private-forged\"}}\n",
        ),
    )?;
    let path = dir.path().join("report.zip");
    let output = command(&config)
        .args(["--format", "zip", "--output"])
        .arg(&path)
        .arg("--log-file")
        .arg(&log)
        .assert()
        .success()
        .get_output()
        .clone();
    assert_eq!(output.stderr, [] as [u8; 0]);
    let report = archived_report(&path, &output.stdout)?;
    assert!(report.starts_with("rs-pass-server diagnostic report\n"));
    assert!(report.contains("migration: 2\n"));
    assert!(report.ends_with(
        "error_events: 3\nlevel=ERROR status=500 code=SRV-SYNC-SRV-INTERNAL\n\
         level=WARN code=SRV-DEBUG-REPORT-WRITE\nlevel=WARN\n"
    ));
    for secret in [
        "private",
        "192.0.2.37",
        "31299",
        "https://",
        dir.path()
            .to_str()
            .ok_or_else(|| anyhow::anyhow!("test path"))?,
    ] {
        assert!(!report.contains(secret), "report disclosed {secret}");
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        assert_eq!(
            std::fs::metadata(&path)?.permissions().mode() & 0o777,
            0o600
        );
    }
    let version: u64 = database.pragma_query_value(None, "user_version", |row| row.get(0))?;
    assert_eq!(version, 2);
    let value: String = database.query_row("SELECT value FROM sentinel", [], |row| row.get(0))?;
    assert_eq!(value, "private-db-value");

    let original = std::fs::read(&path)?;
    let refused = command(&config)
        .args(["--format", "zip", "--output"])
        .arg(&path)
        .assert()
        .code(1)
        .get_output()
        .clone();
    assert_eq!(std::fs::read(&path)?, original);
    assert_create_failure(&refused, dir.path())?;
    Ok(())
}

#[test]
fn zip_remains_available_with_missing_database_or_invalid_configuration() -> anyhow::Result<()> {
    let dir = tempfile::tempdir()?;
    let database = dir.path().join("private-missing.sqlite3");
    let config = config(
        dir.path(),
        database
            .to_str()
            .ok_or_else(|| anyhow::anyhow!("test path"))?,
        "",
    )?;
    for (name, reason) in [
        ("missing", "migration: unavailable (database missing)"),
        ("invalid", "configuration_error: SRV-CONFIG-INVALID"),
    ] {
        if name == "invalid" {
            std::fs::write(&config, "max_vaults = 'private-invalid-value'\n")?;
        }
        let path = dir.path().join(format!("{name}.zip"));
        let output = command(&config)
            .args(["--format", "zip", "--output"])
            .arg(&path)
            .arg("--log-file")
            .arg(dir.path())
            .assert()
            .success()
            .get_output()
            .clone();
        assert_eq!(output.stderr, [] as [u8; 0]);
        let report = archived_report(&path, &output.stdout)?;
        assert!(report.contains(reason));
        assert!(report.contains("logs: unavailable\n"));
        assert!(!report.contains("private"));
        assert!(!database.exists());
    }
    Ok(())
}

#[test]
fn format_requires_output_and_archive_creation_refuses_unsafe_destinations() -> anyhow::Result<()> {
    let dir = tempfile::tempdir()?;
    let config = config(dir.path(), "sqlite::memory:", "")?;
    for format in ["zip", "text"] {
        let output = command(&config)
            .args(["--format", format])
            .assert()
            .code(2)
            .get_output()
            .clone();
        assert_eq!(output.stdout, [] as [u8; 0]);
        assert!(String::from_utf8(output.stderr)?.contains("--output"));
    }
    let path = dir.path().join("private-missing-parent/report.zip");
    let output = command(&config)
        .args(["--format", "zip", "--output"])
        .arg(&path)
        .assert()
        .code(1)
        .get_output()
        .clone();
    assert!(!path.exists());
    assert_create_failure(&output, dir.path())?;
    #[cfg(unix)]
    {
        let target = dir.path().join("private-sentinel");
        std::fs::write(&target, b"unchanged")?;
        let link = dir.path().join("private-link.zip");
        std::os::unix::fs::symlink(&target, &link)?;
        let output = command(&config)
            .args(["--format", "zip", "--output"])
            .arg(&link)
            .assert()
            .code(1)
            .get_output()
            .clone();
        assert_eq!(std::fs::read(&target)?, b"unchanged");
        assert!(std::fs::symlink_metadata(&link)?.file_type().is_symlink());
        assert_create_failure(&output, dir.path())?;
    }
    Ok(())
}

fn archived_report(path: &Path, stdout: &[u8]) -> anyhow::Result<String> {
    let mut archive = zip::ZipArchive::new(std::fs::File::open(path)?)?;
    assert_eq!(archive.len(), 1);
    let mut entry = archive.by_index(0)?;
    assert_eq!(entry.name()?, "report.txt");
    let mut report = String::new();
    entry.read_to_string(&mut report)?;
    assert_eq!(report.as_bytes(), stdout);
    Ok(report)
}

fn assert_create_failure(output: &std::process::Output, dir: &Path) -> anyhow::Result<()> {
    assert!(
        output
            .stdout
            .starts_with(b"rs-pass-server diagnostic report\n")
    );
    let stderr = std::str::from_utf8(&output.stderr)?;
    assert!(stderr.contains("[SRV-DEBUG-REPORT-CREATE]"));
    assert!(stderr.contains("\"code\":\"SRV-DEBUG-REPORT-CREATE\""));
    assert!(!stderr.contains("private"));
    assert!(!stderr.contains(dir.to_str().ok_or_else(|| anyhow::anyhow!("test path"))?));
    Ok(())
}
