//! Operator registration policy protects new vaults without changing existing access.

use reqwest::StatusCode;
use reqwest::blocking::Response;
use rs_pass_server::Config;
use rs_pass_sync_proto::Cursor;
use rs_pass_sync_proto::server::{ErrorCode, REGISTRATION_HEADER};
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};

use crate::admin::{self, ADMIN, REGISTRATION, assert_private, overview, url};
use crate::support::{Server, TestResult, Vault, code, memory_config, vault_with_device};
use crate::usage::usage;

const NEW_TOKEN: &str = "replacement-registration-0123456789abcdef";

fn config() -> Config {
    Config {
        database_url: memory_config().database_url,
        rate_limit_per_second: 0,
        ..admin::config()
    }
}

fn endpoint(server: &Server) -> String {
    url(server, "/admin/api/registration")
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

fn save(server: &Server, body: &Value) -> TestResult {
    let response = change(server, body)?;
    assert_private(&response);
    assert_eq!(response.status(), StatusCode::NO_CONTENT);
    assert!(response.bytes()?.is_empty());
    Ok(())
}

fn policy(server: &Server, required: bool, source: &str) -> TestResult {
    let data = overview(server)?;
    assert_eq!(data["limits"]["registration_required"], required);
    assert_eq!(data["limits"]["registration_source"], source);
    let serialized = data.to_string();
    for secret in [ADMIN, REGISTRATION, NEW_TOKEN] {
        assert!(!serialized.contains(secret));
    }
    Ok(())
}

fn register(server: &Server, token: Option<&str>, expected: StatusCode) -> TestResult {
    let vault = Vault::new()?;
    let response = server.put_join(vault.id, &vault.join, token)?;
    assert_eq!(response.status(), expected);
    if expected == StatusCode::FORBIDDEN {
        assert_eq!(code(response)?.1, ErrorCode::RegistrationRequired);
    }
    Ok(())
}

#[test]
fn restoring_configuration_keeps_legacy_registration_token_semantics() -> TestResult {
    for token in ["", "12345"] {
        let server = Server::start(Config {
            registration_token: Some(token.into()),
            ..config()
        })?;
        save(&server, &json!({"mode":"token", "token":NEW_TOKEN}))?;
        save(&server, &json!({"mode":"config"}))?;
        register(&server, Some(token), StatusCode::CREATED)?;
        register(
            &server,
            None,
            if token.is_empty() {
                StatusCode::CREATED
            } else {
                StatusCode::FORBIDDEN
            },
        )?;
    }
    Ok(())
}

#[test]
fn rotating_registration_token_preserves_existing_vaults_and_device_access() -> TestResult {
    let server = Server::start(Config {
        registration_token: Some(REGISTRATION.into()),
        ..config()
    })?;
    let vault = Vault::new()?;
    assert_eq!(
        server
            .put_join(vault.id, &vault.join, Some(REGISTRATION))?
            .status(),
        StatusCode::CREATED
    );
    let mut device = vault.device()?;
    let device_token = server.login(&vault, &device)?;
    let frames = device.frames(2)?;
    assert_eq!(
        server
            .push(&device_token, vault.id, device.id, Cursor::START, &frames)?
            .status(),
        StatusCode::OK
    );
    let before = usage(&server, &vault, &device_token)?;
    policy(&server, true, "config")?;
    save(&server, &json!({"mode":"token", "token":NEW_TOKEN}))?;
    save(&server, &json!({"mode":"token", "token":NEW_TOKEN}))?;
    policy(&server, true, "override")?;
    for token in [
        None,
        Some(REGISTRATION),
        Some(ADMIN),
        Some(device_token.as_str()),
    ] {
        register(&server, token, StatusCode::FORBIDDEN)?;
    }
    register(&server, Some(NEW_TOKEN), StatusCode::CREATED)?;
    let candidate = Vault::new()?;
    let response = server
        .http
        .put(server.vault_url(candidate.id, "join"))
        .header(REGISTRATION_HEADER, NEW_TOKEN)
        .header(REGISTRATION_HEADER, "wrong")
        .body(candidate.join.to_cbor()?)
        .send()?;
    assert_eq!(code(response)?.1, ErrorCode::RegistrationRequired);
    assert_eq!(
        server.put_join(vault.id, &vault.join, None)?.status(),
        StatusCode::OK
    );
    assert_eq!(usage(&server, &vault, &device_token)?, before);
    let fresh = server.login(&vault, &device)?;
    assert_eq!(usage(&server, &vault, &fresh)?, before);
    let response = server.pull(&device_token, vault.id, device.id, 0)?;
    let pulled: rs_pass_sync_proto::server::LogChunk =
        rs_pass_sync_proto::server::decode(&response.bytes()?)?;
    assert_eq!(pulled.frames, frames.concat());
    save(&server, &json!({"mode":"open"}))?;
    policy(&server, false, "override")?;
    register(&server, None, StatusCode::CREATED)?;
    save(&server, &json!({"mode":"config"}))?;
    save(&server, &json!({"mode":"config"}))?;
    policy(&server, true, "config")?;
    register(&server, Some(NEW_TOKEN), StatusCode::FORBIDDEN)?;
    register(&server, Some(REGISTRATION), StatusCode::CREATED)?;
    Ok(())
}

#[test]
fn registration_change_authenticates_operator_before_reading_body() -> TestResult {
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
    policy(&server, false, "config")?;
    Ok(())
}

#[test]
fn invalid_registration_changes_fail_privately_without_replacing_policy() -> TestResult {
    let server = Server::start(config())?;
    save(&server, &json!({"mode":"token", "token":NEW_TOKEN}))?;
    for body in [
        "{".to_owned(),
        "{}".to_owned(),
        "null".to_owned(),
        "[]".to_owned(),
        json!({"mode":"unknown"}).to_string(),
        json!({"mode":"token"}).to_string(),
        json!({"mode":"token", "token":null}).to_string(),
        json!({"mode":"token", "token":1}).to_string(),
        json!({"mode":"token", "token":""}).to_string(),
        json!({"mode":"token", "token":"x".repeat(31)}).to_string(),
        json!({"mode":"token", "token":"x".repeat(257)}).to_string(),
        json!({"mode":"token", "token":"пароль".repeat(10)}).to_string(),
        json!({"mode":"token", "token":format!("{} ", "x".repeat(32))}).to_string(),
        json!({"mode":"token", "token":ADMIN}).to_string(),
        json!({"mode":"token", "token":NEW_TOKEN, "private-unknown-field":1}).to_string(),
        json!({"mode":"open", "token":NEW_TOKEN}).to_string(),
        json!({"mode":"open", "token":null}).to_string(),
        json!({"mode":"config", "token":null}).to_string(),
        json!({"mode":"config", "private-unknown-field":1}).to_string(),
        "{\"mode\":\"open\",\"mode\":\"config\"}".to_owned(),
        format!("{{\"mode\":\"token\",\"token\":\"{NEW_TOKEN}\",\"token\":\"{REGISTRATION}\"}}"),
    ] {
        let response = server
            .http
            .put(endpoint(&server))
            .bearer_auth(ADMIN)
            .header("content-type", "application/json")
            .body(body)
            .send()?;
        assert_private(&response);
        assert_eq!(code(response)?.1, ErrorCode::Invalid);
        policy(&server, true, "override")?;
    }
    for content_type in [None, Some("text/plain")] {
        let mut request = server
            .http
            .put(endpoint(&server))
            .bearer_auth(ADMIN)
            .body("{\"mode\":\"open\"}");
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
    register(&server, Some(NEW_TOKEN), StatusCode::CREATED)?;
    register(&server, None, StatusCode::FORBIDDEN)?;
    let minimum = "x".repeat(32);
    save(&server, &json!({"mode":"token", "token":minimum}))?;
    register(&server, Some(&minimum), StatusCode::CREATED)?;
    let token = format!("{}-._~+/=", "x".repeat(249));
    assert_eq!(token.len(), 256);
    save(&server, &json!({"mode":"token", "token":token}))?;
    register(&server, Some(&token), StatusCode::CREATED)?;
    save(&server, &json!({"mode":"config"}))?;
    policy(&server, false, "config")?;
    Ok(())
}

#[test]
fn saved_registration_policy_survives_restart_and_disabled_admin_with_only_hash_stored()
-> TestResult {
    let dir = tempfile::tempdir()?;
    let database = dir.path().join("server.sqlite3");
    let config = Config {
        database_url: database.display().to_string(),
        registration_token: Some(REGISTRATION.into()),
        ..config()
    };
    let server = Server::start(config.clone())?;
    save(&server, &json!({"mode":"token", "token":NEW_TOKEN}))?;
    let connection = rusqlite::Connection::open(&database)?;
    let digest: Vec<u8> = connection.query_row(
        "SELECT token_hash FROM admin_registration WHERE id = 1",
        [],
        |row| row.get(0),
    )?;
    assert_eq!(digest, Sha256::digest(NEW_TOKEN.as_bytes()).as_slice());
    drop(connection);
    drop(server);
    let changed_config = Config {
        registration_token: Some("new-config-token".into()),
        ..config.clone()
    };
    let disabled = Server::start(Config {
        admin_token: None,
        ..changed_config.clone()
    })?;
    register(&disabled, Some(NEW_TOKEN), StatusCode::CREATED)?;
    register(&disabled, Some("new-config-token"), StatusCode::FORBIDDEN)?;
    let response = change(&disabled, &json!({"mode":"open"}))?;
    assert_private(&response);
    assert_eq!(code(response)?.1, ErrorCode::NotFound);
    drop(disabled);
    let server = Server::start(changed_config.clone())?;
    policy(&server, true, "override")?;
    save(&server, &json!({"mode":"open"}))?;
    drop(server);
    let server = Server::start(changed_config)?;
    policy(&server, false, "override")?;
    register(&server, None, StatusCode::CREATED)?;
    save(&server, &json!({"mode":"config"}))?;
    policy(&server, true, "config")?;
    register(&server, Some("new-config-token"), StatusCode::CREATED)?;
    drop(server);
    let server = Server::start(Config {
        registration_token: None,
        ..config
    })?;
    policy(&server, false, "config")?;
    register(&server, None, StatusCode::CREATED)?;
    let connection = rusqlite::Connection::open(database)?;
    assert_eq!(
        connection.query_row::<u64, _, _>(
            "SELECT COUNT(*) FROM admin_registration",
            [],
            |row| row.get(0),
        )?,
        0
    );
    Ok(())
}

#[test]
fn committed_registration_changes_are_seen_by_other_server_instances() -> TestResult {
    let dir = tempfile::tempdir()?;
    let database_url = if std::env::var_os("RS_PASS_TEST_POSTGRES_URL").is_some() {
        memory_config().database_url
    } else {
        dir.path().join("server.sqlite3").display().to_string()
    };
    let config = Config {
        database_url,
        ..config()
    };
    let first = Server::start(config.clone())?;
    policy(&first, false, "config")?;
    let second = Server::start(config)?;
    policy(&second, false, "config")?;
    save(&first, &json!({"mode":"token", "token":NEW_TOKEN}))?;
    policy(&second, true, "override")?;
    register(&second, None, StatusCode::FORBIDDEN)?;
    register(&second, Some(NEW_TOKEN), StatusCode::CREATED)?;
    save(&second, &json!({"mode":"open"}))?;
    policy(&first, false, "override")?;
    register(&first, None, StatusCode::CREATED)?;
    save(&first, &json!({"mode":"config"}))?;
    policy(&second, false, "config")?;
    Ok(())
}

#[test]
fn failed_registration_write_preserves_policy_and_hides_storage_error() -> TestResult {
    let dir = tempfile::tempdir()?;
    let database = dir.path().join("server.sqlite3");
    let server = Server::start(Config {
        database_url: database.display().to_string(),
        ..config()
    })?;
    save(&server, &json!({"mode":"token", "token":NEW_TOKEN}))?;
    let connection = rusqlite::Connection::open(database)?;
    connection.execute_batch(
        "CREATE TRIGGER reject_registration_update BEFORE UPDATE ON admin_registration
         BEGIN SELECT RAISE(ABORT, 'private-registration-storage-error'); END;
         CREATE TRIGGER reject_registration_delete BEFORE DELETE ON admin_registration
         BEGIN SELECT RAISE(ABORT, 'private-registration-storage-error'); END;",
    )?;
    for body in [json!({"mode":"open"}), json!({"mode":"config"})] {
        let response = change(&server, &body)?;
        assert_private(&response);
        assert_eq!(code(response)?.1, ErrorCode::Internal);
        policy(&server, true, "override")?;
        register(&server, None, StatusCode::FORBIDDEN)?;
        register(&server, Some(NEW_TOKEN), StatusCode::CREATED)?;
    }
    Ok(())
}

#[test]
fn registration_change_shares_admin_ip_rate_limit() -> TestResult {
    let server = Server::start(Config {
        rate_limit_per_second: 1,
        rate_limit_burst: 1,
        ..config()
    })?;
    let response = change(&server, &json!({"mode":"config"}))?;
    assert_eq!(response.status(), StatusCode::NO_CONTENT);
    let response = change(&server, &json!({"mode":"open"}))?;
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

#[test]
fn unreadable_registration_policy_fails_closed_without_breaking_existing_access() -> TestResult {
    let dir = tempfile::tempdir()?;
    let database = dir.path().join("server.sqlite3");
    let server = Server::start(Config {
        database_url: database.display().to_string(),
        ..config()
    })?;
    let (vault, device, token) = vault_with_device(&server)?;
    let before = usage(&server, &vault, &token)?;
    save(&server, &json!({"mode":"token", "token":NEW_TOKEN}))?;
    let connection = rusqlite::Connection::open(database)?;
    connection.execute_batch("DROP TABLE admin_registration")?;
    for credential in [None, Some(NEW_TOKEN)] {
        register(&server, credential, StatusCode::INTERNAL_SERVER_ERROR)?;
    }
    let response = server
        .http
        .get(url(&server, "/admin/api/overview"))
        .bearer_auth(ADMIN)
        .send()?;
    assert_private(&response);
    assert_eq!(code(response)?.1, ErrorCode::Internal);
    assert_eq!(usage(&server, &vault, &token)?, before);
    let fresh = server.login(&vault, &device)?;
    assert_eq!(usage(&server, &vault, &fresh)?, before);
    assert_eq!(
        server.put_join(vault.id, &vault.join, None)?.status(),
        StatusCode::OK
    );
    Ok(())
}
