//! Persistent operator vault-count limits apply at atomic vault creation.

use reqwest::StatusCode;
use reqwest::blocking::Response;
use rs_pass_server::Config;
use rs_pass_sync_proto::server::ErrorCode;
use serde_json::{Value, json};

use crate::admin::{self, ADMIN, REGISTRATION, assert_private, overview, url};
use crate::support::{Server, TestResult, Vault, code, memory_config, vault_with_device};
use crate::usage::usage;

fn config() -> Config {
    Config {
        database_url: memory_config().database_url,
        max_vaults: u64::MAX,
        rate_limit_per_second: 0,
        ..admin::config()
    }
}

fn endpoint(server: &Server) -> String {
    url(server, "/admin/api/vault-limit")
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

fn save(server: &Server, limit: Option<u64>) -> TestResult {
    let response = change(server, &json!({"max_vaults":limit}))?;
    assert_private(&response);
    assert_eq!(response.status(), StatusCode::NO_CONTENT);
    assert!(response.bytes()?.is_empty());
    Ok(())
}

fn policy(server: &Server, limit: u64, source: &str) -> TestResult {
    let data = overview(server)?;
    assert_eq!(data["limits"]["max_vaults"], limit);
    assert_eq!(data["limits"]["max_vaults_source"], source);
    Ok(())
}

fn register(server: &Server, expected: StatusCode) -> TestResult {
    let vault = Vault::new()?;
    let response = server.put_join(vault.id, &vault.join, None)?;
    assert_eq!(response.status(), expected);
    if expected == StatusCode::INSUFFICIENT_STORAGE {
        assert_eq!(code(response)?.1, ErrorCode::Quota);
    }
    Ok(())
}

#[test]
fn lowering_vault_limit_preserves_access_and_deletion_frees_registration_slot() -> TestResult {
    let server = Server::start(config())?;
    let initial = overview(&server)?["totals"]["vaults"].as_u64().unwrap();
    let (vault, device, token) = vault_with_device(&server)?;
    let other = Vault::new()?;
    assert_eq!(
        server.put_join(other.id, &other.join, None)?.status(),
        StatusCode::CREATED
    );
    let before = usage(&server, &vault, &token)?;
    policy(&server, u64::MAX, "config")?;
    save(&server, Some(initial + 2))?;
    save(&server, Some(initial + 2))?;
    policy(&server, initial + 2, "override")?;
    register(&server, StatusCode::INSUFFICIENT_STORAGE)?;
    let response = server
        .http
        .delete(url(&server, &format!("/admin/api/vaults/{}", other.id)))
        .bearer_auth(ADMIN)
        .send()?;
    assert_eq!(response.status(), StatusCode::NO_CONTENT);
    register(&server, StatusCode::CREATED)?;
    save(&server, Some(1))?;
    register(&server, StatusCode::INSUFFICIENT_STORAGE)?;
    assert_eq!(overview(&server)?["totals"]["vaults"], initial + 2);
    assert_eq!(usage(&server, &vault, &token)?, before);
    let fresh = server.login(&vault, &device)?;
    assert_eq!(usage(&server, &vault, &fresh)?, before);
    assert_eq!(
        server.put_join(vault.id, &vault.join, None)?.status(),
        StatusCode::OK
    );
    save(&server, Some(0))?;
    policy(&server, 0, "override")?;
    register(&server, StatusCode::CREATED)?;
    save(&server, Some(9_007_199_254_740_991))?;
    policy(&server, 9_007_199_254_740_991, "override")?;
    save(&server, None)?;
    save(&server, None)?;
    policy(&server, u64::MAX, "config")?;
    register(&server, StatusCode::CREATED)?;
    Ok(())
}

#[test]
fn vault_limit_change_authenticates_operator_before_reading_body() -> TestResult {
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
    policy(&server, u64::MAX, "config")?;
    Ok(())
}

#[test]
fn invalid_vault_limits_fail_privately_without_replacing_saved_limit() -> TestResult {
    let server = Server::start(config())?;
    save(&server, Some(1))?;
    for body in [
        "{",
        "{}",
        "null",
        "[]",
        "{\"max_vaults\":-1}",
        "{\"max_vaults\":1.0}",
        "{\"max_vaults\":1e2}",
        "{\"max_vaults\":true}",
        "{\"max_vaults\":\"1\"}",
        "{\"max_vaults\":{}}",
        "{\"max_vaults\":[]}",
        "{\"max_vaults\":9007199254740992}",
        "{\"max_vaults\":18446744073709551615}",
        "{\"max_vaults\":1,\"private-unknown-field\":1}",
        "{\"max_vaults\":1,\"max_vaults\":null}",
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
            .body("{\"max_vaults\":null}");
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
fn saved_vault_limit_survives_restart_and_disabled_admin_then_restores_configuration() -> TestResult
{
    let dir = tempfile::tempdir()?;
    let database = dir.path().join("server.sqlite3");
    let settings = Config {
        database_url: database.display().to_string(),
        max_vaults: 0,
        ..config()
    };
    let server = Server::start(settings.clone())?;
    register(&server, StatusCode::CREATED)?;
    save(&server, Some(1))?;
    let connection = rusqlite::Connection::open(&database)?;
    assert_eq!(
        connection.query_row::<u64, _, _>(
            "SELECT max_vaults FROM admin_vault_limit WHERE id = 1",
            [],
            |row| row.get(0)
        )?,
        1
    );
    drop(connection);
    drop(server);
    let disabled = Server::start(Config {
        admin_token: None,
        ..settings.clone()
    })?;
    register(&disabled, StatusCode::INSUFFICIENT_STORAGE)?;
    let response = change(&disabled, &json!({"max_vaults":null}))?;
    assert_private(&response);
    assert_eq!(code(response)?.1, ErrorCode::NotFound);
    drop(disabled);
    let server = Server::start(settings.clone())?;
    policy(&server, 1, "override")?;
    save(&server, None)?;
    policy(&server, 0, "config")?;
    register(&server, StatusCode::CREATED)?;
    drop(server);
    let server = Server::start(Config {
        max_vaults: 2,
        ..settings
    })?;
    policy(&server, 2, "config")?;
    register(&server, StatusCode::INSUFFICIENT_STORAGE)?;
    let connection = rusqlite::Connection::open(database)?;
    assert_eq!(
        connection
            .query_row::<u64, _, _>("SELECT COUNT(*) FROM admin_vault_limit", [], |row| row
                .get(0))?,
        0
    );
    Ok(())
}

#[test]
fn shared_database_serializes_new_vaults_and_sees_committed_limit_changes() -> TestResult {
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
    let initial = overview(&first)?["totals"]["vaults"].as_u64().unwrap();
    let second = Server::start(settings)?;
    policy(&second, u64::MAX, "config")?;
    save(&first, Some(initial + 1))?;
    policy(&second, initial + 1, "override")?;
    let barrier = std::sync::Arc::new(std::sync::Barrier::new(8));
    let mut workers = Vec::new();
    for index in 0..8 {
        let server = if index % 2 == 0 { &first } else { &second };
        let vault = Vault::new()?;
        let endpoint = server.vault_url(vault.id, "join");
        let body = vault.join.to_cbor()?;
        let http = server.http.clone();
        let barrier = std::sync::Arc::clone(&barrier);
        workers.push(std::thread::spawn(move || {
            barrier.wait();
            http.put(endpoint).body(body).send()
        }));
    }
    let mut created = 0;
    for worker in workers {
        let response = worker.join().expect("registration worker")?;
        if response.status() == StatusCode::CREATED {
            created += 1;
        } else {
            assert_eq!(code(response)?.1, ErrorCode::Quota);
        }
    }
    assert_eq!(created, 1);
    assert_eq!(overview(&first)?["totals"]["vaults"], initial + 1);
    save(&second, Some(0))?;
    policy(&first, 0, "override")?;
    register(&first, StatusCode::CREATED)?;
    save(&first, None)?;
    policy(&second, u64::MAX, "config")?;
    Ok(())
}

#[test]
fn failed_limit_write_preserves_policy_and_unreadable_limit_fails_closed() -> TestResult {
    let dir = tempfile::tempdir()?;
    let database = dir.path().join("server.sqlite3");
    let server = Server::start(Config {
        database_url: database.display().to_string(),
        ..config()
    })?;
    let (vault, device, token) = vault_with_device(&server)?;
    let before = usage(&server, &vault, &token)?;
    save(&server, Some(1))?;
    let connection = rusqlite::Connection::open(database)?;
    connection.execute_batch(
        "CREATE TRIGGER reject_limit_update BEFORE UPDATE ON admin_vault_limit
         BEGIN SELECT RAISE(ABORT, 'private-limit-storage-error'); END;
         CREATE TRIGGER reject_limit_delete BEFORE DELETE ON admin_vault_limit
         BEGIN SELECT RAISE(ABORT, 'private-limit-storage-error'); END;",
    )?;
    for limit in [Some(0), None] {
        let response = change(&server, &json!({"max_vaults":limit}))?;
        assert_private(&response);
        assert_eq!(code(response)?.1, ErrorCode::Internal);
        policy(&server, 1, "override")?;
        register(&server, StatusCode::INSUFFICIENT_STORAGE)?;
    }
    connection.execute_batch("DROP TABLE admin_vault_limit")?;
    register(&server, StatusCode::INTERNAL_SERVER_ERROR)?;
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

#[test]
fn vault_limit_change_shares_admin_ip_rate_limit() -> TestResult {
    let server = Server::start(Config {
        rate_limit_per_second: 1,
        rate_limit_burst: 1,
        ..config()
    })?;
    let response = change(&server, &json!({"max_vaults":null}))?;
    assert_eq!(response.status(), StatusCode::NO_CONTENT);
    let response = change(&server, &json!({"max_vaults":0}))?;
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
