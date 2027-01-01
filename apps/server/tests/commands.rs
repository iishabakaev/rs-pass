//! Server command errors keep user data out of stderr, structured logs and reviewed reports.

use std::fmt::Write as _;
use std::io::{Read as _, Write as _};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::time::Duration;

use assert_cmd::Command;
use assert_cmd::cargo::cargo_bin_cmd;

fn command(config: &Path) -> Command {
    let mut command = cargo_bin_cmd!("rs-pass-server");
    command
        .env_clear()
        .envs(std::env::var_os("SystemRoot").map(|root| ("SystemRoot", root)))
        .env("RUST_LOG", "debug")
        .arg("--config")
        .arg(config);
    command
}

fn config(dir: &Path, extra: &str) -> anyhow::Result<PathBuf> {
    let path = dir.join("private-config.toml");
    std::fs::write(
        &path,
        format!(
            "listen = '127.0.0.1:0'\ndatabase_url = 'sqlite::memory:'\n\
             registration_token = 'private-registration-token'\n{extra}",
        ),
    )?;
    Ok(path)
}

fn failure(command: &mut Command, code: &str) -> anyhow::Result<String> {
    let output = command.assert().code(1).get_output().clone();
    assert_eq!(output.stdout, [] as [u8; 0]);
    let text = String::from_utf8(output.stderr)?;
    assert!(text.ends_with(&format!("[{code}]\n")), "{text}");
    let codes: Vec<String> = text
        .lines()
        .filter_map(|line| serde_json::from_str::<serde_json::Value>(line).ok())
        .filter_map(|event| event["fields"]["code"].as_str().map(str::to_owned))
        .collect();
    assert_eq!(codes, [code], "log the command failure once");
    assert!(!text.contains("private"), "{text}");
    Ok(text)
}

#[test]
fn configuration_failures_hide_file_and_environment_values() -> anyhow::Result<()> {
    let dir = tempfile::tempdir()?;
    let path = config(dir.path(), "max_vaults = 'private-invalid-value'\n")?;
    for args in [&[][..], &["serve"][..], &["healthcheck"][..]] {
        failure(command(&path).args(args), "SRV-CONFIG-INVALID")?;
    }
    let path = config(dir.path(), "")?;
    failure(
        command(&path).env("RS_PASS_SERVER_MAX_VAULTS", "private-invalid-value"),
        "SRV-CONFIG-INVALID",
    )?;
    std::fs::remove_file(&path)?;
    failure(&mut command(&path), "SRV-CONFIG-INVALID")?;
    assert!(!dir.path().join("rs-pass-server.sqlite3").exists());
    Ok(())
}

#[test]
fn startup_codes_distinguish_listener_database_and_tls_without_paths() -> anyhow::Result<()> {
    let dir = tempfile::tempdir()?;
    let path = config(dir.path(), "")?;
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let address = listener.local_addr()?.to_string();
    let text = failure(
        command(&path).env("RS_PASS_SERVER_LISTEN", &address),
        "SRV-SERVE-LISTEN",
    )?;
    assert!(!text.contains(&address));
    let database = dir.path().join("private-missing-dir/db.sqlite3");
    failure(
        command(&path).env("RS_PASS_SERVER_DATABASE_URL", database.as_os_str()),
        "SRV-SERVE-DB",
    )?;
    let path = config(dir.path(), "tls_cert = 'private-certificate.pem'\n")?;
    for operation in ["serve", "healthcheck"] {
        failure(command(&path).arg(operation), "SRV-CONFIG-TLS")?;
    }
    let path = config(
        dir.path(),
        "tls_cert = 'private-certificate.pem'\ntls_key = 'private-key.pem'\n",
    )?;
    failure(&mut command(&path), "SRV-SERVE-TLS")?;
    Ok(())
}

#[test]
fn healthcheck_status_reaches_stderr_log_and_report_without_response_text() -> anyhow::Result<()> {
    let dir = tempfile::tempdir()?;
    let path = config(dir.path(), "")?;
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let address = listener.local_addr()?.to_string();
    let server = std::thread::spawn(move || -> std::io::Result<()> {
        let (mut stream, _) = listener.accept()?;
        stream.set_read_timeout(Some(Duration::from_secs(5)))?;
        // Consume the headers before closing so Windows does not reset the response.
        let mut request = Vec::new();
        while !request.ends_with(b"\r\n\r\n") {
            let mut byte = [0];
            stream.read_exact(&mut byte)?;
            request.push(byte[0]);
            assert!(request.len() < 8192);
        }
        stream.write_all(
            b"HTTP/1.1 503 private-response\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        )
    });
    let text = failure(
        command(&path)
            .arg("healthcheck")
            .env("RS_PASS_SERVER_LISTEN", &address),
        "SRV-HEALTHCHECK-HTTP-503",
    )?;
    server.join().expect("test HTTP server")?;
    assert!(!text.contains(&address), "{text}");
    let log = dir.path().join("private-server.log");
    std::fs::write(&log, text)?;
    let output = command(&path)
        .args(["debug", "report", "--log-file"])
        .arg(log)
        .assert()
        .success()
        .get_output()
        .clone();
    let report = String::from_utf8(output.stdout)?;
    assert!(report.contains("level=ERROR code=SRV-HEALTHCHECK-HTTP-503\n"));
    assert!(!report.contains("private"));
    assert!(!report.contains(&address));
    Ok(())
}

#[test]
fn usage_errors_keep_clap_exit_status_and_no_diagnostic_code() {
    let output = cargo_bin_cmd!("rs-pass-server")
        .env_clear()
        .arg("--unknown")
        .assert()
        .code(2)
        .get_output()
        .clone();
    assert!(!String::from_utf8_lossy(&output.stderr).contains("SRV-"));
}

#[test]
fn report_retains_known_command_codes_but_drops_forged_code_values() -> anyhow::Result<()> {
    let dir = tempfile::tempdir()?;
    let path = config(dir.path(), "")?;
    let log = dir.path().join("server.log");
    let mut text = failure(
        command(&path).env("RS_PASS_SERVER_MAX_VAULTS", "private-value"),
        "SRV-CONFIG-INVALID",
    )?;
    for code in [
        "SRV-SERVE-TLS-private-value",
        "SRV-CONFIG-private-value",
        "SRV-HEALTHCHECK-HTTP-0503",
        "SRV-HEALTHCHECK-HTTP-+503",
        "SRV-HEALTHCHECK-HTTP-503-private-value",
        "SRV-HEALTHCHECK-HTTP-200",
    ] {
        writeln!(
            text,
            "{}",
            serde_json::json!({ "level": "WARN", "fields": { "code": code } }),
        )?;
    }
    std::fs::write(&log, text)?;
    let output = command(&path)
        .args(["debug", "report", "--log-file"])
        .arg(log)
        .assert()
        .success()
        .get_output()
        .clone();
    let text = String::from_utf8(output.stdout)?;
    assert!(text.contains("level=ERROR code=SRV-CONFIG-INVALID\n"));
    assert_eq!(text.matches(" code=").count(), 1);
    assert!(!text.contains("private"));
    Ok(())
}
