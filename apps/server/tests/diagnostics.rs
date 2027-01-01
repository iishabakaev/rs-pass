//! Local server reports redact untrusted inputs and never initialize or upgrade a database.

#[path = "diagnostics/archive.rs"]
mod archive;

use std::path::Path;

use assert_cmd::Command;
use assert_cmd::cargo::cargo_bin_cmd;
use rusqlite::Connection;

fn command(config: &Path) -> Command {
    let mut command = cargo_bin_cmd!("rs-pass-server");
    command
        .env_clear()
        .arg("--config")
        .arg(config)
        .args(["debug", "report"]);
    command
}

fn config(dir: &Path, database: &str, extra: &str) -> anyhow::Result<std::path::PathBuf> {
    let config = dir.join("server.toml");
    std::fs::write(
        &config,
        format!(
            "database_url = {}\n{extra}",
            serde_json::to_string(database)?,
        ),
    )?;
    Ok(config)
}

#[test]
fn report_reads_live_wal_without_migrating_or_disclosing_user_data() -> anyhow::Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("confidential.sqlite3");
    let database = Connection::open(&path)?;
    database.execute_batch(
        "PRAGMA journal_mode=WAL; PRAGMA wal_autocheckpoint=0;
         CREATE TABLE sentinel(value TEXT); INSERT INTO sentinel VALUES ('private-db-value');
         PRAGMA user_version=2;",
    )?;
    let config = config(
        dir.path(),
        &format!("sqlite://{}", path.display()),
        "listen = '192.0.2.37:31299'\nregistration_token = 'private-registration-token'\n\
         tls_cert = '/private/certificate.pem'\ntls_key = '/private/private-key.pem'\n\
         max_vaults = 7\nadmin_token = 'private-admin-token-0123456789abcdef'\n",
    )?;
    let log = dir.path().join("private.log");
    std::fs::write(
        &log,
        concat!(
            "{\"level\":\"ERROR\",\"fields\":{\"message\":\"private-log-message\",\"status\":503,",
            "\"url\":\"https://private.example\",\"error\":\"private-token\"},",
            "\"span\":{\"route\":\"/private/route\",\"vault\":\"private-id\"}}\n",
            "{\"level\":\"INFO\",\"fields\":{\"status\":403}}\n",
            "{\"level\":\"WARN\",\"fields\":{\"status\":200}}\n",
            "{\"level\":\"private-level\",\"fields\":{\"status\":500}}\n",
            "{\"level\":\"ERROR\",\"fields\":{\"status\":\"private-status\"}}\n",
            "{\"level\":\"ERROR\",\"fields\":{\"status\":500,\"code\":\"SRV-SYNC-SRV-INTERNAL\"}}\n",
            "{\"level\":\"WARN\",\"fields\":{\"code\":\"SRV-SYNC-SRV-private-token\"}}\n",
            "{\"level\":\"WARN\",\"fields\":{\"code\":\"SRV-SYNC-SRV-INTERNAL-private-token\"}}\n",
        ),
    )?;
    let output = command(&config)
        .arg("--log-file")
        .arg(log)
        .assert()
        .success()
        .get_output()
        .clone();
    let text = String::from_utf8(output.stdout)?;
    assert_eq!(output.stderr, [] as [u8; 0]);
    assert!(text.contains("migration: 2\n"));
    assert!(text.contains("max_vaults: 7\n"));
    assert!(text.contains("registration_token: true\n"));
    assert!(text.contains("admin_enabled: true\n"));
    assert!(text.contains("tls: configured\n"));
    assert!(text.contains(
        "error_events: 6\nlevel=ERROR status=503\nlevel=INFO status=403\nlevel=WARN\n\
             level=ERROR status=500 code=SRV-SYNC-SRV-INTERNAL\nlevel=WARN\nlevel=WARN\n"
    ));
    for secret in ["private", "confidential", "192.0.2.37", "31299", "https://"] {
        assert!(!text.contains(secret), "report disclosed {secret}");
    }
    assert!(
        !text.contains(
            dir.path()
                .to_str()
                .ok_or_else(|| anyhow::anyhow!("test path"))?
        )
    );
    let version: u64 = database.pragma_query_value(None, "user_version", |row| row.get(0))?;
    assert_eq!(version, 2);
    let tables: String = database.query_row(
        "SELECT group_concat(name) FROM sqlite_master WHERE type='table'",
        [],
        |row| row.get(0),
    )?;
    assert_eq!(tables, "sentinel");
    Ok(())
}

#[test]
fn report_does_not_create_missing_database_or_initialize_empty_database() -> anyhow::Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("missing.sqlite3");
    let config = config(
        dir.path(),
        path.to_str().ok_or_else(|| anyhow::anyhow!("test path"))?,
        "",
    )?;
    let output = command(&config).assert().success().get_output().clone();
    assert!(
        String::from_utf8(output.stdout)?.contains("migration: unavailable (database missing)")
    );
    assert!(!path.exists());
    std::fs::write(&path, [])?;
    let output = command(&config).assert().success().get_output().clone();
    assert!(String::from_utf8(output.stdout)?.contains("migration: 0\n"));
    assert_eq!(std::fs::read(&path)?, [] as [u8; 0]);
    Ok(())
}

#[test]
fn report_saves_exact_preview_with_private_permissions_and_refuses_overwrite() -> anyhow::Result<()>
{
    let dir = tempfile::tempdir()?;
    let config = config(dir.path(), "sqlite::memory:", "")?;
    let path = dir.path().join("report.txt");
    let output = command(&config)
        .arg("--output")
        .arg(&path)
        .assert()
        .success()
        .get_output()
        .clone();
    assert_eq!(std::fs::read(&path)?, output.stdout);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        assert_eq!(
            std::fs::metadata(&path)?.permissions().mode() & 0o777,
            0o600
        );
    }
    let second = command(&config)
        .arg("--output")
        .arg(&path)
        .assert()
        .failure()
        .get_output()
        .clone();
    assert_eq!(std::fs::read(&path)?, output.stdout);
    assert_eq!(second.stdout, output.stdout);
    let error = String::from_utf8(second.stderr)?;
    assert!(error.contains("new file required"));
    assert!(error.contains("[SRV-DEBUG-REPORT-CREATE]"));
    assert!(
        !error.contains(
            dir.path()
                .to_str()
                .ok_or_else(|| anyhow::anyhow!("test path"))?
        )
    );
    Ok(())
}

#[test]
fn invalid_config_and_unreadable_logs_still_produce_redacted_report() -> anyhow::Result<()> {
    let dir = tempfile::tempdir()?;
    let config = dir.path().join("private-config.toml");
    std::fs::write(&config, "max_vaults = 'private-invalid-value'\n")?;
    let output = command(&config)
        .arg("--log-file")
        .arg(dir.path())
        .assert()
        .success()
        .get_output()
        .clone();
    let text = String::from_utf8(output.stdout)?;
    assert!(text.contains("configuration: unavailable\n"));
    assert!(text.contains("configuration_error: SRV-CONFIG-INVALID\n"));
    assert!(text.contains("logs: unavailable\n"));
    assert!(!text.contains("private"));
    assert_eq!(output.stderr, [] as [u8; 0]);
    Ok(())
}

#[test]
fn log_tail_is_bounded_and_retains_only_latest_failure_metadata() -> anyhow::Result<()> {
    let dir = tempfile::tempdir()?;
    let config = config(dir.path(), "sqlite::memory:", "")?;
    let log = dir.path().join("server.log");
    let mut text = String::from("{\"level\":\"ERROR\",\"fields\":{\"status\":401}}\n");
    text.push_str(&"x".repeat(256 * 1024));
    text.push('\n');
    for _ in 0..105 {
        text.push_str("{\"level\":\"INFO\",\"fields\":{\"status\":502}}\n");
    }
    text.push_str("{\"level\":\"ERROR\",\"fields\":{\"status\":503}}\n");
    std::fs::write(&log, text)?;
    let output = command(&config)
        .arg("--log-file")
        .arg(log)
        .assert()
        .success()
        .get_output()
        .clone();
    let text = String::from_utf8(output.stdout)?;
    assert!(text.contains("log_tail_bytes_limit: 262144\nerror_events: 100\n"));
    assert!(!text.contains("status=401"));
    assert_eq!(text.matches("status=502").count(), 99);
    assert!(text.ends_with("level=ERROR status=503\n"));
    Ok(())
}
