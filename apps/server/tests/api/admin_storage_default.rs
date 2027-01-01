//! Persistent default quotas apply unless a vault has its own override.

use reqwest::StatusCode;
use reqwest::blocking::Response;
use rs_pass_model::VaultId;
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
        vault_quota_bytes: u64::MAX,
        rate_limit_per_second: 0,
        ..admin::config()
    }
}

fn endpoint(server: &Server) -> String {
    url(server, "/admin/api/storage-default")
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

fn save(server: &Server, quota: Option<u64>) -> TestResult {
    let response = change(server, &json!({"vault_quota_bytes":quota}))?;
    assert_private(&response);
    assert_eq!(response.status(), StatusCode::NO_CONTENT);
    assert!(response.bytes()?.is_empty());
    Ok(())
}

fn policy(server: &Server, quota: u64, source: &str) -> TestResult {
    let data = overview(server)?;
    assert_eq!(data["limits"]["vault_quota_bytes"], quota);
    assert_eq!(data["limits"]["vault_quota_bytes_source"], source);
    Ok(())
}

fn vault_quota(server: &Server, vault: VaultId, quota: Option<u64>) -> TestResult {
    let response = server
        .http
        .put(url(server, &format!("/admin/api/vaults/{vault}/quota")))
        .bearer_auth(ADMIN)
        .header("content-type", "application/json")
        .body(json!({"quota_bytes":quota}).to_string())
        .send()?;
    assert_eq!(response.status(), StatusCode::NO_CONTENT);
    Ok(())
}

#[test]
fn lowering_default_preserves_data_and_vault_overrides_take_precedence() -> TestResult {
    let server = Server::start(config())?;
    let (vault, mut device, token) = vault_with_device(&server)?;
    let (other, mut neighbor, other_token) = vault_with_device(&server)?;
    let initial = device.frames(2)?;
    assert_eq!(
        server
            .push(&token, vault.id, device.id, Cursor::START, &initial)?
            .status(),
        StatusCode::OK
    );
    let before = usage(&server, &vault, &token)?;
    let head = device.cursor;
    let next = device.frames(1)?;
    vault_quota(&server, other.id, Some(32768))?;
    policy(&server, u64::MAX, "config")?;
    for quota in [before.stored_bytes - 1, 0] {
        save(&server, Some(quota))?;
        policy(&server, quota, "override")?;
        let current = usage(&server, &vault, &token)?;
        assert_eq!(current.stored_bytes, before.stored_bytes);
        assert_eq!(current.device_count, before.device_count);
        assert_eq!(current.quota_bytes, quota);
        assert_eq!(
            code(server.push(&token, vault.id, device.id, head, &next)?)?.1,
            ErrorCode::Quota
        );
        assert_eq!(
            code(server.put_join(vault.id, &vault.join, None)?)?.1,
            ErrorCode::Quota
        );
        server.login(&vault, &device)?;
        assert_eq!(usage(&server, &other, &other_token)?.quota_bytes, 32768);
    }
    let fresh = Vault::new()?;
    assert_eq!(
        code(server.put_join(fresh.id, &fresh.join, None)?)?.1,
        ErrorCode::Quota
    );
    let response = server.pull(&token, vault.id, device.id, 0)?;
    assert_eq!(response.status(), StatusCode::OK);
    let pulled: wire::LogChunk = wire::decode(&response.bytes()?)?;
    assert_eq!(pulled.frames, initial.concat());
    let frames = neighbor.frames(1)?;
    assert_eq!(
        server
            .push(&other_token, other.id, neighbor.id, Cursor::START, &frames)?
            .status(),
        StatusCode::OK
    );
    assert_eq!(
        server.put_join(other.id, &other.join, None)?.status(),
        StatusCode::OK
    );
    vault_quota(&server, other.id, None)?;
    assert_eq!(usage(&server, &other, &other_token)?.quota_bytes, 0);
    vault_quota(&server, other.id, Some(0))?;
    save(&server, Some(9_007_199_254_740_991))?;
    policy(&server, 9_007_199_254_740_991, "override")?;
    assert_eq!(
        usage(&server, &vault, &token)?.quota_bytes,
        9_007_199_254_740_991
    );
    assert_eq!(usage(&server, &other, &other_token)?.quota_bytes, 0);
    assert_eq!(
        server
            .push(&token, vault.id, device.id, head, &next)?
            .status(),
        StatusCode::OK
    );
    save(&server, None)?;
    save(&server, None)?;
    policy(&server, u64::MAX, "config")?;
    assert_eq!(usage(&server, &vault, &token)?.quota_bytes, u64::MAX);
    assert_eq!(usage(&server, &other, &other_token)?.quota_bytes, 0);
    Ok(())
}

#[test]
fn default_checks_exact_new_join_push_and_replacement_sizes_above_configuration() -> TestResult {
    let server = Server::start(Config {
        vault_quota_bytes: 0,
        ..config()
    })?;
    let vault = Vault::new()?;
    let join_bytes = vault.join.to_cbor()?.len() as u64;
    save(&server, Some(join_bytes - 1))?;
    assert_eq!(
        code(server.put_join(vault.id, &vault.join, None)?)?.1,
        ErrorCode::Quota
    );
    save(&server, Some(join_bytes))?;
    assert_eq!(
        server.put_join(vault.id, &vault.join, None)?.status(),
        StatusCode::CREATED
    );
    let mut device = vault.device()?;
    let token = server.login(&vault, &device)?;
    let frames = device.frames_sized(2, 5000)?;
    let total = join_bytes + frames.concat().len() as u64;
    save(&server, Some(total - 1))?;
    assert_eq!(
        code(server.push(&token, vault.id, device.id, Cursor::START, &frames)?)?.1,
        ErrorCode::Quota
    );
    save(&server, Some(total))?;
    assert_eq!(
        server
            .push(&token, vault.id, device.id, Cursor::START, &frames)?
            .status(),
        StatusCode::OK
    );
    assert_eq!(usage(&server, &vault, &token)?.stored_bytes, total);
    let grown = vault.next_join(|join| join.wrapped_keyset.resize(600, 7))?;
    let grown_total = total - join_bytes + grown.to_cbor()?.len() as u64;
    save(&server, Some(grown_total - 1))?;
    assert_eq!(
        code(server.put_join(vault.id, &grown, None)?)?.1,
        ErrorCode::Quota
    );
    assert_eq!(usage(&server, &vault, &token)?.stored_bytes, total);
    save(&server, Some(grown_total))?;
    assert_eq!(
        server.put_join(vault.id, &grown, None)?.status(),
        StatusCode::OK
    );
    assert_eq!(usage(&server, &vault, &token)?.stored_bytes, grown_total);
    save(&server, None)?;
    assert_eq!(usage(&server, &vault, &token)?.quota_bytes, 0);
    Ok(())
}

#[test]
fn storage_default_change_authenticates_operator_before_reading_body() -> TestResult {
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
fn invalid_storage_defaults_fail_privately_without_replacing_saved_limit() -> TestResult {
    let server = Server::start(config())?;
    save(&server, Some(1))?;
    for body in [
        "{",
        "{}",
        "null",
        "[]",
        "{\"vault_quota_bytes\":-1}",
        "{\"vault_quota_bytes\":1.0}",
        "{\"vault_quota_bytes\":1e2}",
        "{\"vault_quota_bytes\":true}",
        "{\"vault_quota_bytes\":\"1\"}",
        "{\"vault_quota_bytes\":{}}",
        "{\"vault_quota_bytes\":[]}",
        "{\"vault_quota_bytes\":9007199254740992}",
        "{\"vault_quota_bytes\":18446744073709551615}",
        "{\"vault_quota_bytes\":1,\"private-unknown-field\":1}",
        "{\"vault_quota_bytes\":1,\"vault_quota_bytes\":null}",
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
            .body("{\"vault_quota_bytes\":null}");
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
fn saved_storage_default_survives_restart_disabled_admin_and_reset_tracks_configuration()
-> TestResult {
    let dir = tempfile::tempdir()?;
    let database = dir.path().join("server.sqlite3");
    let settings = Config {
        database_url: database.display().to_string(),
        vault_quota_bytes: 16384,
        ..config()
    };
    let server = Server::start(settings.clone())?;
    let (vault, device, token) = vault_with_device(&server)?;
    save(&server, Some(0))?;
    drop(server);
    let disabled = Server::start(Config {
        admin_token: None,
        vault_quota_bytes: 8192,
        ..settings.clone()
    })?;
    disabled.login(&vault, &device)?;
    assert_eq!(usage(&disabled, &vault, &token)?.quota_bytes, 0);
    assert_eq!(
        code(disabled.put_join(vault.id, &vault.join, None)?)?.1,
        ErrorCode::Quota
    );
    let fresh = Vault::new()?;
    assert_eq!(
        code(disabled.put_join(fresh.id, &fresh.join, None)?)?.1,
        ErrorCode::Quota
    );
    let response = change(&disabled, &json!({"vault_quota_bytes":null}))?;
    assert_private(&response);
    assert_eq!(code(response)?.1, ErrorCode::NotFound);
    drop(disabled);
    let server = Server::start(Config {
        vault_quota_bytes: 8192,
        ..settings.clone()
    })?;
    policy(&server, 0, "override")?;
    save(&server, None)?;
    policy(&server, 8192, "config")?;
    assert_eq!(
        server.put_join(vault.id, &vault.join, None)?.status(),
        StatusCode::OK
    );
    drop(server);
    let server = Server::start(Config {
        vault_quota_bytes: 4096,
        ..settings
    })?;
    policy(&server, 4096, "config")?;
    assert_eq!(usage(&server, &vault, &token)?.quota_bytes, 4096);
    let connection = rusqlite::Connection::open(database)?;
    assert_eq!(
        connection.query_row::<u64, _, _>(
            "SELECT COUNT(*) FROM admin_storage_default",
            [],
            |row| row.get(0)
        )?,
        0
    );
    Ok(())
}

#[test]
fn shared_database_instances_see_committed_default_changes_without_restart() -> TestResult {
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
    save(&first, Some(0))?;
    policy(&second, 0, "override")?;
    assert_eq!(usage(&second, &vault, &token)?.quota_bytes, 0);
    assert_eq!(
        code(second.put_join(vault.id, &vault.join, None)?)?.1,
        ErrorCode::Quota
    );
    let fresh = Vault::new()?;
    assert_eq!(
        code(second.put_join(fresh.id, &fresh.join, None)?)?.1,
        ErrorCode::Quota
    );
    save(&second, Some(32768))?;
    policy(&first, 32768, "override")?;
    assert_eq!(
        first.put_join(fresh.id, &fresh.join, None)?.status(),
        StatusCode::CREATED
    );
    save(&first, None)?;
    policy(&second, u64::MAX, "config")?;
    Ok(())
}

#[test]
fn failed_default_edits_preserve_policy_and_unreadable_default_refuses_affected_writes()
-> TestResult {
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
    save(&server, Some(32768))?;
    let connection = rusqlite::Connection::open(database)?;
    connection.execute_batch(
        "CREATE TRIGGER reject_default_update BEFORE UPDATE ON admin_storage_default
         BEGIN SELECT RAISE(ABORT, 'private-storage-default-error'); END;
         CREATE TRIGGER reject_default_delete BEFORE DELETE ON admin_storage_default
         BEGIN SELECT RAISE(ABORT, 'private-storage-default-error'); END;",
    )?;
    for quota in [Some(0), None] {
        let response = change(&server, &json!({"vault_quota_bytes":quota}))?;
        assert_private(&response);
        assert_eq!(code(response)?.1, ErrorCode::Internal);
        policy(&server, 32768, "override")?;
    }
    connection.execute_batch("DROP TABLE admin_storage_default")?;
    let fresh = Vault::new()?;
    assert_eq!(
        code(server.put_join(fresh.id, &fresh.join, None)?)?.1,
        ErrorCode::Internal
    );
    let head = device.cursor;
    let next = device.frames(1)?;
    assert_eq!(
        code(server.push(&token, vault.id, device.id, head, &next)?)?.1,
        ErrorCode::Internal
    );
    assert_eq!(
        code(server.put_join(vault.id, &vault.join, None)?)?.1,
        ErrorCode::Internal
    );
    let response = server
        .http
        .get(url(&server, "/admin/api/overview"))
        .bearer_auth(ADMIN)
        .send()?;
    assert_private(&response);
    assert_eq!(code(response)?.1, ErrorCode::Internal);
    server.login(&vault, &device)?;
    let response = server.pull(&token, vault.id, device.id, 0)?;
    assert_eq!(response.status(), StatusCode::OK);
    let pulled: wire::LogChunk = wire::decode(&response.bytes()?)?;
    assert_eq!(pulled.frames, frames.concat());
    // A vault override is independent of an unreadable server default.
    vault_quota(&server, vault.id, Some(32768))?;
    assert_eq!(usage(&server, &vault, &token)?.quota_bytes, 32768);
    assert_eq!(
        server
            .push(&token, vault.id, device.id, head, &next)?
            .status(),
        StatusCode::OK
    );
    assert_eq!(
        server.put_join(vault.id, &vault.join, None)?.status(),
        StatusCode::OK
    );
    Ok(())
}

#[test]
fn storage_default_change_shares_admin_ip_rate_limit() -> TestResult {
    let server = Server::start(Config {
        rate_limit_per_second: 1,
        rate_limit_burst: 1,
        ..config()
    })?;
    let response = change(&server, &json!({"vault_quota_bytes":null}))?;
    assert_eq!(response.status(), StatusCode::NO_CONTENT);
    let response = change(&server, &json!({"vault_quota_bytes":0}))?;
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
