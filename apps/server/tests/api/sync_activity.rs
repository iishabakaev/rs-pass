use reqwest::StatusCode;
use rs_pass_model::{DeviceId, VaultId};
use rs_pass_server::Config;
use rs_pass_sync_proto::Cursor;
use rs_pass_sync_proto::server::ErrorCode;

use super::admin::{config, overview};
use crate::support::{Device, Server, TestResult, Vault, code, vault_with_device};

fn activity(server: &Server, vault: VaultId) -> TestResult<Option<u64>> {
    let data = overview(server)?;
    let row = data["vaults"]
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["id"] == vault.to_string())
        .expect("registered vault");
    Ok(row["last_sync_ms"].as_u64())
}

fn reset_activity(db: &rusqlite::Connection, vault: VaultId) -> TestResult {
    db.execute(
        "UPDATE vaults SET last_sync_ms = 0 WHERE id = ?1",
        [vault.as_bytes()],
    )?;
    Ok(())
}

#[test]
fn only_successful_sync_requests_advance_activity() -> TestResult {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("server.sqlite3");
    let server = Server::start(Config {
        database_url: path.display().to_string(),
        rate_limit_per_second: 0,
        ..config()
    })?;
    let (vault, mut device, token) = vault_with_device(&server)?;
    let db = rusqlite::Connection::open(path)?;
    non_sync_reads_leave_activity_unknown(&server, &vault, &device, &token)?;
    successful_sync_advances_activity(&server, &db, &vault, &mut device, &token)?;
    failed_sync_preserves_activity(&server, &db, &vault, &device, &token)?;
    Ok(())
}

fn non_sync_reads_leave_activity_unknown(
    server: &Server,
    vault: &Vault,
    device: &Device,
    token: &str,
) -> TestResult {
    assert_eq!(activity(server, vault.id)?, None);
    for path in ["usage", "audit", "join"] {
        assert_eq!(
            server
                .http
                .get(server.vault_url(vault.id, path))
                .bearer_auth(token)
                .send()?
                .status(),
            StatusCode::OK
        );
    }
    assert_eq!(
        server.put_join(vault.id, &vault.join, None)?.status(),
        StatusCode::OK
    );
    server.login(vault, device)?;
    assert_eq!(activity(server, vault.id)?, None);

    Ok(())
}

fn successful_sync_advances_activity(
    server: &Server,
    db: &rusqlite::Connection,
    vault: &Vault,
    device: &mut Device,
    token: &str,
) -> TestResult {
    assert_eq!(
        server
            .push(
                token,
                vault.id,
                device.id,
                Cursor::START,
                &device.frames(2)?
            )?
            .status(),
        StatusCode::OK
    );
    assert!(activity(server, vault.id)?.unwrap() > 0);
    reset_activity(db, vault.id)?;
    assert_eq!(
        server
            .http
            .get(server.vault_url(vault.id, "heads"))
            .bearer_auth(token)
            .send()?
            .status(),
        StatusCode::OK
    );
    assert!(activity(server, vault.id)?.unwrap() > 0);
    for after in [0, device.cursor.seq] {
        reset_activity(db, vault.id)?;
        assert_eq!(
            server.pull(token, vault.id, device.id, after)?.status(),
            StatusCode::OK
        );
        assert!(activity(server, vault.id)?.unwrap() > 0);
    }
    reset_activity(db, vault.id)?;
    assert_eq!(
        server
            .push(token, vault.id, device.id, device.cursor, &[])?
            .status(),
        StatusCode::OK
    );
    assert!(activity(server, vault.id)?.unwrap() > 0);

    Ok(())
}

fn failed_sync_preserves_activity(
    server: &Server,
    db: &rusqlite::Connection,
    vault: &Vault,
    device: &Device,
    token: &str,
) -> TestResult {
    reset_activity(db, vault.id)?;
    let requests = [
        (
            server
                .http
                .get(server.vault_url(vault.id, "heads"))
                .send()?,
            ErrorCode::Unauthorized,
        ),
        (
            server
                .http
                .get(server.vault_url(VaultId::new_random(), "heads"))
                .bearer_auth(token)
                .send()?,
            ErrorCode::Forbidden,
        ),
        (
            server.pull(token, vault.id, DeviceId::new_random(), 0)?,
            ErrorCode::NotFound,
        ),
        (
            server
                .http
                .get(server.vault_url(vault.id, &format!("devices/{}/log?after=-1", device.id)))
                .bearer_auth(token)
                .send()?,
            ErrorCode::Invalid,
        ),
        (
            server.push(token, vault.id, device.id, Cursor::START, &[])?,
            ErrorCode::Diverged,
        ),
        (
            server.push(token, vault.id, device.id, device.cursor, &[vec![0xff]])?,
            ErrorCode::Invalid,
        ),
    ];
    for (response, expected) in requests {
        assert_eq!(code(response)?.1, expected);
    }
    assert_eq!(activity(server, vault.id)?, Some(0));
    Ok(())
}

#[test]
fn activity_write_failure_does_not_fail_or_repeat_a_sync_exchange() -> TestResult {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("server.sqlite3");
    let server = Server::start(Config {
        database_url: path.display().to_string(),
        rate_limit_per_second: 0,
        ..config()
    })?;
    let (vault, mut device, token) = vault_with_device(&server)?;
    let db = rusqlite::Connection::open(path)?;
    db.execute_batch(
        "CREATE TRIGGER reject_activity BEFORE UPDATE OF last_sync_ms ON vaults
         BEGIN SELECT RAISE(FAIL, 'test activity failure'); END;",
    )?;
    let frames = device.frames(2)?;
    assert_eq!(
        server
            .push(&token, vault.id, device.id, Cursor::START, &frames)?
            .status(),
        StatusCode::OK
    );
    assert_eq!(
        server.pull(&token, vault.id, device.id, 0)?.status(),
        StatusCode::OK
    );
    assert_eq!(
        server
            .http
            .get(server.vault_url(vault.id, "heads"))
            .bearer_auth(&token)
            .send()?
            .status(),
        StatusCode::OK
    );
    assert_eq!(activity(&server, vault.id)?, None);
    assert_eq!(
        code(server.push(&token, vault.id, device.id, Cursor::START, &frames)?)?.1,
        ErrorCode::Diverged,
        "the successful push committed despite the metadata failure"
    );
    Ok(())
}
