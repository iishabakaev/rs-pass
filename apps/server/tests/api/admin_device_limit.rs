//! Persistent operator device limits apply at each new device's first sign-in.

use reqwest::StatusCode;
use reqwest::blocking::Response;
use rs_pass_server::Config;
use rs_pass_sync_proto::Cursor;
use rs_pass_sync_proto::server::{self as wire, ErrorCode};
use serde_json::{Value, json};

use crate::admin::{self, ADMIN, REGISTRATION, assert_private, overview, url};
use crate::support::{Server, TestResult, Vault, code, memory_config, vault_with_device};
use crate::usage::usage;

fn config() -> Config {
    Config {
        database_url: memory_config().database_url,
        max_devices_per_vault: u32::MAX,
        rate_limit_per_second: 0,
        ..admin::config()
    }
}

fn endpoint(server: &Server) -> String {
    url(server, "/admin/api/device-limit")
}

fn change(server: &Server, body: &Value) -> TestResult<Response> {
    Ok(server
        .http
        .put(endpoint(server))
        .bearer_auth(ADMIN)
        .header("content-type", "application/json")
        .body(body.to_string())
        .send()?)
}

fn save(server: &Server, limit: Option<u32>) -> TestResult {
    let response = change(server, &json!({"max_devices_per_vault":limit}))?;
    assert_private(&response);
    assert_eq!(response.status(), StatusCode::NO_CONTENT);
    assert!(response.bytes()?.is_empty());
    Ok(())
}

fn policy(server: &Server, limit: u32, source: &str) -> TestResult {
    let data = overview(server)?;
    assert_eq!(data["limits"]["max_devices_per_vault"], limit);
    assert_eq!(data["limits"]["max_devices_per_vault_source"], source);
    Ok(())
}

fn new_device(server: &Server, vault: &Vault, expected: StatusCode) -> TestResult {
    let device = vault.device()?;
    let request = device.answer(vault.id, &server.challenge(vault.id, device.id)?, true);
    let response = server.session(vault.id, &request)?;
    assert_eq!(response.status(), expected);
    if expected == StatusCode::INSUFFICIENT_STORAGE {
        assert_eq!(code(response)?.1, ErrorCode::Quota);
    }
    Ok(())
}

#[test]
fn lowering_device_limit_preserves_registered_devices_and_zero_blocks_new_signins() -> TestResult {
    let server = Server::start(config())?;
    let (vault, mut first, token) = vault_with_device(&server)?;
    let second = vault.device()?;
    server.login(&vault, &second)?;
    let frames = first.frames(2)?;
    assert_eq!(
        server
            .push(&token, vault.id, first.id, Cursor::START, &frames)?
            .status(),
        StatusCode::OK
    );
    let before = usage(&server, &vault, &token)?;
    policy(&server, u32::MAX, "config")?;
    for limit in [2, 1, 0] {
        save(&server, Some(limit))?;
        policy(&server, limit, "override")?;
        new_device(&server, &vault, StatusCode::INSUFFICIENT_STORAGE)?;
        let current = usage(&server, &vault, &token)?;
        assert_eq!(current.device_count, before.device_count);
        assert_eq!(current.stored_bytes, before.stored_bytes);
        assert_eq!(current.quota_bytes, before.quota_bytes);
        assert_eq!(current.device_limit, u64::from(limit));
        server.login(&vault, &first)?;
        server.login(&vault, &second)?;
    }
    let response = server.pull(&token, vault.id, first.id, 0)?;
    assert_eq!(response.status(), StatusCode::OK);
    let pulled: wire::LogChunk = wire::decode(&response.bytes()?)?;
    assert_eq!(pulled.frames, frames.concat());
    assert_eq!(
        server.put_join(vault.id, &vault.join, None)?.status(),
        StatusCode::OK
    );
    save(&server, Some(3))?;
    new_device(&server, &vault, StatusCode::OK)?;
    // A revoked device retains its registered slot.
    let revocation = vault.revocation(first.id, first.cursor.seq)?;
    let revoked = vault.next_join(|join| join.revocations.push(revocation))?;
    assert_eq!(
        server.put_join(vault.id, &revoked, None)?.status(),
        StatusCode::OK
    );
    new_device(&server, &vault, StatusCode::INSUFFICIENT_STORAGE)?;
    save(&server, Some(u32::MAX))?;
    policy(&server, u32::MAX, "override")?;
    save(&server, None)?;
    save(&server, None)?;
    policy(&server, u32::MAX, "config")?;
    new_device(&server, &vault, StatusCode::OK)?;
    Ok(())
}

#[test]
fn device_limit_change_authenticates_operator_before_reading_body() -> TestResult {
    let server = Server::start(config())?;
    let (_, _, device_token) = vault_with_device(&server)?;
    for credential in [
        None,
        Some("wrong"),
        Some(REGISTRATION),
        Some(device_token.as_str()),
    ] {
        let mut request = server.http.put(endpoint(&server)).body(vec![b'x'; 1025]);
        if let Some(credential) = credential {
            request = request.bearer_auth(credential);
        }
        let response = request.send()?;
        assert_private(&response);
        assert_eq!(code(response)?.1, ErrorCode::Unauthorized);
    }
    for request in [
        server
            .http
            .put(format!("{}?token={ADMIN}", endpoint(&server))),
        server
            .http
            .put(endpoint(&server))
            .header("authorization", format!("Bearer {ADMIN}"))
            .header("authorization", "Bearer wrong"),
    ] {
        let response = request.send()?;
        assert_private(&response);
        assert_eq!(code(response)?.1, ErrorCode::Unauthorized);
    }
    let response = server
        .http
        .get(endpoint(&server))
        .bearer_auth(ADMIN)
        .send()?;
    assert_private(&response);
    assert_eq!(response.status(), StatusCode::METHOD_NOT_ALLOWED);
    policy(&server, u32::MAX, "config")?;
    Ok(())
}

#[test]
fn invalid_device_limits_fail_privately_without_replacing_saved_limit() -> TestResult {
    let server = Server::start(config())?;
    save(&server, Some(1))?;
    for body in [
        "{",
        "{}",
        "null",
        "[]",
        "{\"max_devices_per_vault\":-1}",
        "{\"max_devices_per_vault\":1.0}",
        "{\"max_devices_per_vault\":1e2}",
        "{\"max_devices_per_vault\":true}",
        "{\"max_devices_per_vault\":\"1\"}",
        "{\"max_devices_per_vault\":{}}",
        "{\"max_devices_per_vault\":[]}",
        "{\"max_devices_per_vault\":4294967296}",
        "{\"max_devices_per_vault\":18446744073709551615}",
        "{\"max_devices_per_vault\":1,\"private-unknown-field\":1}",
        "{\"max_devices_per_vault\":1,\"max_devices_per_vault\":null}",
    ] {
        let response = server
            .http
            .put(endpoint(&server))
            .bearer_auth(ADMIN)
            .header("content-type", "application/json")
            .body(body)
            .send()?;
        assert_private(&response);
        assert_eq!(code(response)?.1, ErrorCode::Invalid, "body: {body}");
        policy(&server, 1, "override")?;
    }
    for content_type in [None, Some("text/plain")] {
        let mut request = server
            .http
            .put(endpoint(&server))
            .bearer_auth(ADMIN)
            .body("{\"max_devices_per_vault\":null}");
        if let Some(content_type) = content_type {
            request = request.header("content-type", content_type);
        }
        let response = request.send()?;
        assert_private(&response);
        assert_eq!(code(response)?.1, ErrorCode::Invalid);
    }
    let response = server
        .http
        .put(endpoint(&server))
        .bearer_auth(ADMIN)
        .header("content-type", "application/json")
        .body(vec![b' '; 1025])
        .send()?;
    assert_private(&response);
    assert_eq!(code(response)?.1, ErrorCode::TooLarge);
    policy(&server, 1, "override")?;
    save(&server, None)?;
    Ok(())
}

#[test]
fn saved_device_limit_survives_restart_and_disabled_admin_then_restores_configuration() -> TestResult
{
    let dir = tempfile::tempdir()?;
    let database = dir.path().join("server.sqlite3");
    let settings = Config {
        database_url: database.display().to_string(),
        max_devices_per_vault: 3,
        ..config()
    };
    let server = Server::start(settings.clone())?;
    let (vault, first, token) = vault_with_device(&server)?;
    save(&server, Some(0))?;
    let connection = rusqlite::Connection::open(&database)?;
    assert_eq!(
        connection.query_row::<u32, _, _>(
            "SELECT max_devices_per_vault FROM admin_device_limit WHERE id = 1",
            [],
            |row| row.get(0)
        )?,
        0
    );
    drop(connection);
    drop(server);
    let disabled = Server::start(Config {
        admin_token: None,
        ..settings.clone()
    })?;
    new_device(&disabled, &vault, StatusCode::INSUFFICIENT_STORAGE)?;
    disabled.login(&vault, &first)?;
    assert_eq!(usage(&disabled, &vault, &token)?.device_limit, 0);
    let response = change(&disabled, &json!({"max_devices_per_vault":null}))?;
    assert_private(&response);
    assert_eq!(code(response)?.1, ErrorCode::NotFound);
    drop(disabled);
    let server = Server::start(settings.clone())?;
    policy(&server, 0, "override")?;
    save(&server, None)?;
    policy(&server, 3, "config")?;
    new_device(&server, &vault, StatusCode::OK)?;
    drop(server);
    let server = Server::start(Config {
        max_devices_per_vault: 2,
        ..settings
    })?;
    policy(&server, 2, "config")?;
    new_device(&server, &vault, StatusCode::INSUFFICIENT_STORAGE)?;
    let connection = rusqlite::Connection::open(database)?;
    assert_eq!(
        connection.query_row::<u64, _, _>(
            "SELECT COUNT(*) FROM admin_device_limit",
            [],
            |row| row.get(0)
        )?,
        0
    );
    Ok(())
}

#[test]
fn shared_database_serializes_first_signins_and_sees_committed_device_limit_changes() -> TestResult
{
    let dir = tempfile::tempdir()?;
    let database_url = if std::env::var_os("RS_PASS_TEST_POSTGRES_URL").is_some() {
        memory_config().database_url
    } else {
        dir.path().join("server.sqlite3").display().to_string()
    };
    let settings = Config {
        database_url,
        ..config()
    };
    let first = Server::start(settings.clone())?;
    let (vault, _, token) = vault_with_device(&first)?;
    let second = Server::start(settings)?;
    policy(&second, u32::MAX, "config")?;
    save(&first, Some(2))?;
    policy(&second, 2, "override")?;
    let barrier = std::sync::Arc::new(std::sync::Barrier::new(8));
    let mut workers = Vec::new();
    for index in 0..8 {
        let server = if index % 2 == 0 { &first } else { &second };
        let device = vault.device()?;
        let request = device.answer(vault.id, &server.challenge(vault.id, device.id)?, true);
        let body = wire::encode(&request)?;
        let endpoint = server.vault_url(vault.id, "session");
        let http = server.http.clone();
        let barrier = std::sync::Arc::clone(&barrier);
        workers.push(std::thread::spawn(move || {
            barrier.wait();
            http.post(endpoint).body(body).send()
        }));
    }
    let mut registered = 0;
    for worker in workers {
        let response = worker.join().expect("device registration worker")?;
        if response.status() == StatusCode::OK {
            registered += 1;
        } else {
            assert_eq!(code(response)?.1, ErrorCode::Quota);
        }
    }
    assert_eq!(registered, 1);
    assert_eq!(usage(&first, &vault, &token)?.device_count, 2);
    save(&second, Some(0))?;
    policy(&first, 0, "override")?;
    new_device(&first, &vault, StatusCode::INSUFFICIENT_STORAGE)?;
    save(&first, None)?;
    policy(&second, u32::MAX, "config")?;
    new_device(&second, &vault, StatusCode::OK)?;
    Ok(())
}

#[test]
fn failed_device_limit_write_preserves_policy_and_unreadable_limit_fails_closed() -> TestResult {
    let dir = tempfile::tempdir()?;
    let database = dir.path().join("server.sqlite3");
    let server = Server::start(Config {
        database_url: database.display().to_string(),
        ..config()
    })?;
    let (vault, mut device, token) = vault_with_device(&server)?;
    let frames = device.frames(1)?;
    assert_eq!(
        server
            .push(&token, vault.id, device.id, Cursor::START, &frames)?
            .status(),
        StatusCode::OK
    );
    save(&server, Some(1))?;
    let connection = rusqlite::Connection::open(database)?;
    connection.execute_batch(
        "CREATE TRIGGER reject_limit_update BEFORE UPDATE ON admin_device_limit
         BEGIN SELECT RAISE(ABORT, 'private-device-limit-storage-error'); END;
         CREATE TRIGGER reject_limit_delete BEFORE DELETE ON admin_device_limit
         BEGIN SELECT RAISE(ABORT, 'private-device-limit-storage-error'); END;",
    )?;
    for limit in [Some(0), None] {
        let response = change(&server, &json!({"max_devices_per_vault":limit}))?;
        assert_private(&response);
        assert_eq!(code(response)?.1, ErrorCode::Internal);
        policy(&server, 1, "override")?;
        new_device(&server, &vault, StatusCode::INSUFFICIENT_STORAGE)?;
    }
    connection.execute_batch("DROP TABLE admin_device_limit")?;
    new_device(&server, &vault, StatusCode::INTERNAL_SERVER_ERROR)?;
    let response = server
        .http
        .get(url(&server, "/admin/api/overview"))
        .bearer_auth(ADMIN)
        .send()?;
    assert_private(&response);
    assert_eq!(code(response)?.1, ErrorCode::Internal);
    // Existing devices and sync stay available even if the policy cannot be read.
    server.login(&vault, &device)?;
    assert_eq!(
        server.pull(&token, vault.id, device.id, 0)?.status(),
        StatusCode::OK
    );
    assert_eq!(
        server.put_join(vault.id, &vault.join, None)?.status(),
        StatusCode::OK
    );
    Ok(())
}

#[test]
fn device_limit_change_shares_admin_ip_rate_limit() -> TestResult {
    let server = Server::start(Config {
        rate_limit_per_second: 1,
        rate_limit_burst: 1,
        ..config()
    })?;
    let response = change(&server, &json!({"max_devices_per_vault":null}))?;
    assert_eq!(response.status(), StatusCode::NO_CONTENT);
    let response = change(&server, &json!({"max_devices_per_vault":0}))?;
    assert_private(&response);
    assert_eq!(code(response)?.1, ErrorCode::RateLimited);
    let response = server
        .http
        .get(url(&server, "/admin/api/overview"))
        .bearer_auth(ADMIN)
        .send()?;
    assert_private(&response);
    assert_eq!(code(response)?.1, ErrorCode::RateLimited);
    Ok(())
}
