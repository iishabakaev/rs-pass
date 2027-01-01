//! Operator storage quotas affect only the chosen vault and survive restarts.

use reqwest::StatusCode;
use reqwest::blocking::Response;
use rs_pass_model::VaultId;
use rs_pass_server::Config;
use rs_pass_sync_proto::Cursor;
use rs_pass_sync_proto::server::ErrorCode;
use serde_json::{Value, json};

use crate::admin::{self, ADMIN, REGISTRATION, assert_private, overview, url};
use crate::support::{Server, TestResult, code, memory_config, vault_with_device};
use crate::usage::usage;

fn config() -> Config {
    Config {
        database_url: memory_config().database_url,
        rate_limit_per_second: 0,
        ..admin::config()
    }
}

fn endpoint(server: &Server, vault: VaultId) -> String {
    url(server, &format!("/admin/api/vaults/{vault}/quota"))
}

fn set_quota(server: &Server, vault: VaultId, quota: Option<u64>) -> TestResult<Response> {
    Ok(server
        .http
        .put(endpoint(server, vault))
        .bearer_auth(ADMIN)
        .header("content-type", "application/json")
        .body(json!({ "quota_bytes": quota }).to_string())
        .send()?)
}

fn save(server: &Server, vault: VaultId, quota: Option<u64>) -> TestResult {
    let response = set_quota(server, vault, quota)?;
    assert_private(&response);
    assert_eq!(response.status(), StatusCode::NO_CONTENT);
    assert!(response.bytes()?.is_empty());
    Ok(())
}

fn row(overview: &Value, vault: VaultId) -> &Value {
    overview["vaults"]
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["id"] == vault.to_string())
        .unwrap()
}

#[test]
fn operator_quota_selects_one_vault_and_blocks_writes_without_removing_data() -> TestResult {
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
    let neighbor_before = usage(&server, &other, &other_token)?;
    let overview_before = overview(&server)?;
    save(&server, vault.id, Some(0))?;
    save(&server, vault.id, Some(0))?;
    assert_eq!(
        usage(&server, &vault, &token)?.stored_bytes,
        before.stored_bytes
    );
    assert_eq!(usage(&server, &vault, &token)?.quota_bytes, 0);
    assert_eq!(usage(&server, &other, &other_token)?, neighbor_before);
    let after = overview(&server)?;
    let mut expected = row(&overview_before, vault.id).clone();
    expected["quota_bytes"] = json!(0);
    assert_eq!(row(&after, vault.id), &expected);
    assert_eq!(row(&after, other.id), row(&overview_before, other.id));
    assert_eq!(after["limits"], overview_before["limits"]);
    assert_eq!(after["totals"], overview_before["totals"]);
    let head = device.cursor;
    let next = device.frames(1)?;
    assert_eq!(
        code(server.push(&token, vault.id, device.id, head, &next)?)?.1,
        ErrorCode::Quota
    );
    assert_eq!(
        code(server.put_join(vault.id, &vault.join, None)?)?.1,
        ErrorCode::Quota
    );
    let response = server.pull(&token, vault.id, device.id, 0)?;
    assert_eq!(response.status(), StatusCode::OK);
    let pulled: rs_pass_sync_proto::server::LogChunk =
        rs_pass_sync_proto::server::decode(&response.bytes()?)?;
    assert_eq!(pulled.frames, initial.concat());
    let fresh = server.login(&vault, &device)?;
    assert_eq!(usage(&server, &vault, &fresh)?.quota_bytes, 0);
    let neighbor_frames = neighbor.frames(1)?;
    assert_eq!(
        server
            .push(
                &other_token,
                other.id,
                neighbor.id,
                Cursor::START,
                &neighbor_frames
            )?
            .status(),
        StatusCode::OK
    );
    save(&server, vault.id, None)?;
    assert_eq!(
        usage(&server, &vault, &token)?.quota_bytes,
        before.quota_bytes
    );
    assert!(row(&overview(&server)?, vault.id)["quota_bytes"].is_null());
    assert_eq!(
        server
            .push(&token, vault.id, device.id, head, &next)?
            .status(),
        StatusCode::OK
    );
    Ok(())
}

#[test]
fn raised_override_allows_exact_size_push_and_join_above_server_default() -> TestResult {
    let server = Server::start(Config {
        vault_quota_bytes: 4096,
        ..config()
    })?;
    let (vault, mut device, token) = vault_with_device(&server)?;
    let frames = device.frames_sized(2, 5000)?;
    let total = vault.join.to_cbor()?.len() as u64
        + frames.iter().map(|frame| frame.len() as u64).sum::<u64>();
    assert!(total > 4096);
    save(&server, vault.id, Some(total - 1))?;
    assert_eq!(
        code(server.push(&token, vault.id, device.id, Cursor::START, &frames)?)?.1,
        ErrorCode::Quota
    );
    save(&server, vault.id, Some(total))?;
    assert_eq!(
        server
            .push(&token, vault.id, device.id, Cursor::START, &frames)?
            .status(),
        StatusCode::OK
    );
    assert_eq!(usage(&server, &vault, &token)?.stored_bytes, total);
    let grown = vault.next_join(|join| join.wrapped_keyset.resize(600, 7))?;
    let grown_total = total - vault.join.to_cbor()?.len() as u64 + grown.to_cbor()?.len() as u64;
    save(&server, vault.id, Some(grown_total - 1))?;
    assert_eq!(
        code(server.put_join(vault.id, &grown, None)?)?.1,
        ErrorCode::Quota
    );
    assert_eq!(usage(&server, &vault, &token)?.stored_bytes, total);
    save(&server, vault.id, Some(grown_total))?;
    assert_eq!(
        server.put_join(vault.id, &grown, None)?.status(),
        StatusCode::OK
    );
    assert_eq!(usage(&server, &vault, &token)?.stored_bytes, grown_total);
    save(&server, vault.id, Some(9_007_199_254_740_991))?;
    assert_eq!(
        usage(&server, &vault, &token)?.quota_bytes,
        9_007_199_254_740_991
    );
    Ok(())
}

#[test]
fn quota_mutation_requires_operator_header_before_parsing_id_or_body() -> TestResult {
    let server = Server::start(config())?;
    let (vault, _, token) = vault_with_device(&server)?;
    let before = usage(&server, &vault, &token)?;
    for credential in [
        None,
        Some("wrong"),
        Some(token.as_str()),
        Some(REGISTRATION),
    ] {
        for endpoint in [
            endpoint(&server, vault.id),
            url(&server, "/admin/api/vaults/private-id/quota"),
        ] {
            let mut request = server.http.put(endpoint).body("private-malformed-body");
            if let Some(credential) = credential {
                request = request.bearer_auth(credential);
            }
            let response = request.send()?;
            assert_private(&response);
            assert_eq!(code(response)?.1, ErrorCode::Unauthorized);
        }
    }
    for request in [
        server
            .http
            .put(format!("{}?token={ADMIN}", endpoint(&server, vault.id))),
        server
            .http
            .put(endpoint(&server, vault.id))
            .header("authorization", format!("Bearer {ADMIN}"))
            .header("authorization", "Bearer wrong"),
    ] {
        assert_eq!(code(request.send()?)?.1, ErrorCode::Unauthorized);
    }
    let response = server
        .http
        .get(endpoint(&server, vault.id))
        .bearer_auth(ADMIN)
        .send()?;
    assert_private(&response);
    assert_eq!(response.status(), StatusCode::METHOD_NOT_ALLOWED);
    assert_eq!(usage(&server, &vault, &token)?, before);
    Ok(())
}

#[test]
fn invalid_or_absent_quota_targets_fail_privately_without_mutation() -> TestResult {
    let server = Server::start(config())?;
    let (vault, _, token) = vault_with_device(&server)?;
    let before = usage(&server, &vault, &token)?;
    for body in [
        "{",
        "{}",
        "null",
        "[]",
        "{\"quota_bytes\":-1}",
        "{\"quota_bytes\":1.5}",
        "{\"quota_bytes\":\"1\"}",
        "{\"quota_bytes\":true}",
        "{\"quota_bytes\":9007199254740992}",
        "{\"quota_bytes\":18446744073709551616}",
        "{\"quota_bytes\":null,\"private-unknown-field\":1}",
        "{\"quota_bytes\":0,\"quota_bytes\":1}",
    ] {
        let response = server
            .http
            .put(endpoint(&server, vault.id))
            .bearer_auth(ADMIN)
            .header("content-type", "application/json")
            .body(body)
            .send()?;
        assert_private(&response);
        assert_eq!(code(response)?.1, ErrorCode::Invalid, "{body}");
        assert_eq!(usage(&server, &vault, &token)?, before);
    }
    for content_type in [None, Some("text/plain")] {
        let mut request = server
            .http
            .put(endpoint(&server, vault.id))
            .bearer_auth(ADMIN)
            .body("{\"quota_bytes\":0}");
        if let Some(content_type) = content_type {
            request = request.header("content-type", content_type);
        }
        let response = request.send()?;
        assert_private(&response);
        assert_eq!(code(response)?.1, ErrorCode::Invalid);
    }
    let response = server
        .http
        .put(endpoint(&server, vault.id))
        .bearer_auth(ADMIN)
        .header("content-type", "application/json")
        .body(vec![b' '; 1025])
        .send()?;
    assert_private(&response);
    assert_eq!(code(response)?.1, ErrorCode::TooLarge);
    assert_eq!(usage(&server, &vault, &token)?, before);
    let response = set_quota(&server, VaultId::new_random(), Some(1))?;
    assert_private(&response);
    assert_eq!(code(response)?.1, ErrorCode::NotFound);
    let response = server
        .http
        .put(url(&server, "/admin/api/vaults/private-id/quota"))
        .bearer_auth(ADMIN)
        .header("content-type", "application/json")
        .body("{\"quota_bytes\":0}")
        .send()?;
    assert_private(&response);
    assert_eq!(code(response)?.1, ErrorCode::Invalid);
    let disabled = Server::start(Config {
        admin_token: None,
        ..config()
    })?;
    let response = set_quota(&disabled, VaultId::new_random(), Some(1))?;
    assert_private(&response);
    assert_eq!(code(response)?.1, ErrorCode::NotFound);
    Ok(())
}

#[test]
fn quota_override_survives_restart_reset_tracks_config_and_recreation_forgets_override()
-> TestResult {
    let dir = tempfile::tempdir()?;
    let config = Config {
        database_url: dir.path().join("server.sqlite3").display().to_string(),
        vault_quota_bytes: 16384,
        ..config()
    };
    let server = Server::start(config.clone())?;
    let (vault, _, token) = vault_with_device(&server)?;
    let initial = usage(&server, &vault, &token)?;
    save(&server, vault.id, Some(0))?;
    drop(server);
    let server = Server::start(Config {
        vault_quota_bytes: 8192,
        ..config.clone()
    })?;
    assert_eq!(usage(&server, &vault, &token)?.quota_bytes, 0);
    assert_eq!(
        usage(&server, &vault, &token)?.stored_bytes,
        initial.stored_bytes
    );
    assert_eq!(row(&overview(&server)?, vault.id)["quota_bytes"], 0);
    save(&server, vault.id, None)?;
    save(&server, vault.id, None)?;
    assert_eq!(usage(&server, &vault, &token)?.quota_bytes, 8192);
    drop(server);
    let server = Server::start(Config {
        vault_quota_bytes: 4096,
        ..config
    })?;
    assert_eq!(usage(&server, &vault, &token)?.quota_bytes, 4096);
    save(&server, vault.id, Some(0))?;
    let response = server
        .http
        .delete(url(&server, &format!("/admin/api/vaults/{}", vault.id)))
        .bearer_auth(ADMIN)
        .send()?;
    assert_eq!(response.status(), StatusCode::NO_CONTENT);
    assert_eq!(
        server.put_join(vault.id, &vault.join, None)?.status(),
        StatusCode::CREATED
    );
    let device = vault.device()?;
    let token = server.login(&vault, &device)?;
    assert_eq!(usage(&server, &vault, &token)?.quota_bytes, 4096);
    assert!(row(&overview(&server)?, vault.id)["quota_bytes"].is_null());
    Ok(())
}

#[test]
fn failed_quota_write_preserves_override_and_storage_errors_remain_private() -> TestResult {
    let dir = tempfile::tempdir()?;
    let database = dir.path().join("server.sqlite3");
    let server = Server::start(Config {
        database_url: database.display().to_string(),
        ..config()
    })?;
    let (vault, _, token) = vault_with_device(&server)?;
    save(&server, vault.id, Some(0))?;
    let connection = rusqlite::Connection::open(database)?;
    connection.execute_batch(
        "CREATE TRIGGER reject_quota_update BEFORE UPDATE OF quota_bytes ON vaults
         BEGIN SELECT RAISE(ABORT, 'private-quota-storage-error'); END;",
    )?;
    let response = set_quota(&server, vault.id, None)?;
    assert_private(&response);
    assert_eq!(code(response)?.1, ErrorCode::Internal);
    assert_eq!(usage(&server, &vault, &token)?.quota_bytes, 0);
    assert_eq!(row(&overview(&server)?, vault.id)["quota_bytes"], 0);
    Ok(())
}

#[test]
fn quota_mutation_shares_admin_api_rate_limit() -> TestResult {
    let server = Server::start(Config {
        rate_limit_per_second: 1,
        rate_limit_burst: 1,
        ..config()
    })?;
    let absent = VaultId::new_random();
    assert_eq!(
        code(set_quota(&server, absent, None)?)?.1,
        ErrorCode::NotFound
    );
    let limited = set_quota(&server, absent, Some(1))?;
    assert_private(&limited);
    assert_eq!(code(limited)?.1, ErrorCode::RateLimited);
    let limited = server
        .http
        .get(url(&server, "/admin/api/overview"))
        .bearer_auth(ADMIN)
        .send()?;
    assert_private(&limited);
    assert_eq!(code(limited)?.1, ErrorCode::RateLimited);
    Ok(())
}
