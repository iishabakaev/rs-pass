//! Operator blocks are relay-local and independent of signed device revocations.

use reqwest::StatusCode;
use reqwest::blocking::Response;
use rs_pass_model::{DeviceId, VaultId};
use rs_pass_server::Config;
use rs_pass_sync_proto::Cursor;
use rs_pass_sync_proto::server::{self as wire, ErrorCode};
use serde_json::{Value, json};

use crate::admin::{self, ADMIN, REGISTRATION, assert_private, url};
use crate::support::{Device, Server, TestResult, Vault, code, memory_config, vault_with_device};
use crate::usage::usage;

fn config() -> Config {
    Config {
        database_url: memory_config().database_url,
        max_devices_per_vault: 200,
        rate_limit_per_second: 0,
        ..admin::config()
    }
}

fn endpoint(server: &Server, vault: VaultId) -> String {
    url(server, &format!("/admin/api/vaults/{vault}/devices"))
}

fn block_endpoint(server: &Server, vault: VaultId, device: DeviceId) -> String {
    format!("{}/{device}/block", endpoint(server, vault))
}

fn change(server: &Server, vault: VaultId, device: DeviceId, body: &str) -> TestResult<Response> {
    Ok(server
        .http
        .put(block_endpoint(server, vault, device))
        .bearer_auth(ADMIN)
        .header("content-type", "application/json")
        .body(body.to_owned())
        .send()?)
}

fn block(server: &Server, vault: VaultId, device: DeviceId, blocked: bool) -> TestResult {
    let response = change(
        server,
        vault,
        device,
        &json!({"blocked":blocked}).to_string(),
    )?;
    assert_private(&response);
    assert_eq!(response.status(), StatusCode::NO_CONTENT);
    assert!(response.bytes()?.is_empty());
    Ok(())
}

fn devices(server: &Server, vault: VaultId, after: Option<DeviceId>) -> TestResult<Value> {
    let endpoint = endpoint(server, vault);
    let endpoint = after.map_or_else(
        || endpoint.clone(),
        |after| format!("{endpoint}?after={after}"),
    );
    let response = server.http.get(endpoint).bearer_auth(ADMIN).send()?;
    assert_private(&response);
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(response.headers()["content-type"], "application/json");
    Ok(serde_json::from_slice(&response.bytes()?)?)
}

fn denied_routes(server: &Server, vault: VaultId, device: DeviceId, token: &str) -> TestResult {
    for request in [
        server.http.get(server.vault_url(vault, "heads")),
        server.http.get(server.vault_url(vault, "usage")),
        server
            .http
            .get(server.vault_url(vault, &format!("devices/{device}/log?after=0"))),
        server
            .http
            .post(server.vault_url(vault, &format!("devices/{device}/log")))
            .body("unparsed-body"),
        server
            .http
            .post(server.vault_url(vault, &format!("devices/{device}/mirror")))
            .body("unparsed-body"),
        server.http.get(server.vault_url(vault, "audit")),
        server.http.delete(server.url(&format!("vaults/{vault}"))),
    ] {
        let (status, error, _) = code(request.bearer_auth(token).send()?)?;
        assert_eq!(
            (status, error),
            (StatusCode::FORBIDDEN, ErrorCode::Forbidden)
        );
    }
    Ok(())
}

fn refused_login(server: &Server, vault: &Vault, device: &Device, error: ErrorCode) -> TestResult {
    for with_cert in [false, true] {
        let challenge = server.challenge(vault.id, device.id)?;
        let request = device.answer(vault.id, &challenge, with_cert);
        assert_eq!(code(server.session(vault.id, &request)?)?.1, error);
        assert_eq!(
            code(server.session(vault.id, &request)?)?.1,
            ErrorCode::Unauthorized,
            "a refused sign-in still consumes its challenge"
        );
    }
    Ok(())
}

#[test]
fn block_denies_existing_tokens_and_new_signins_without_removing_device_data() -> TestResult {
    let server = Server::start(config())?;
    let (vault, mut first, token) = vault_with_device(&server)?;
    let second = vault.device()?;
    let other_token = server.login(&vault, &second)?;
    let frames = first.frames(2)?;
    assert_eq!(
        server
            .push(&token, vault.id, first.id, Cursor::START, &frames)?
            .status(),
        StatusCode::OK
    );
    let before = usage(&server, &vault, &other_token)?;
    let pending = first.answer(vault.id, &server.challenge(vault.id, first.id)?, false);
    block(&server, vault.id, first.id, true)?;
    block(&server, vault.id, first.id, true)?;
    denied_routes(&server, vault.id, first.id, &token)?;
    assert_eq!(
        code(server.session(vault.id, &pending)?)?.1,
        ErrorCode::Forbidden
    );
    refused_login(&server, &vault, &first, ErrorCode::Forbidden)?;
    let head = first.cursor;
    let more = first.frames(1)?;
    let forwarded = server.mirror(&other_token, vault.id, &first, head, &more)?;
    assert_eq!(code(forwarded)?.1, ErrorCode::Forbidden);
    let after = usage(&server, &vault, &other_token)?;
    assert_eq!(before.stored_bytes, after.stored_bytes);
    assert_eq!(before.device_count, after.device_count);
    let response = server.pull(&other_token, vault.id, first.id, 0)?;
    assert_eq!(response.status(), StatusCode::OK);
    let pulled: wire::LogChunk = wire::decode(&response.bytes()?)?;
    assert_eq!(pulled.frames, frames.concat());
    block(&server, vault.id, first.id, false)?;
    block(&server, vault.id, first.id, false)?;
    assert_eq!(
        usage(&server, &vault, &token)?.stored_bytes,
        before.stored_bytes
    );
    server.login(&vault, &first)?;
    let revocation = vault.revocation(first.id, first.cursor.seq)?;
    let revoked = vault.next_join(|join| join.revocations.push(revocation))?;
    assert_eq!(
        server.put_join(vault.id, &revoked, None)?.status(),
        StatusCode::OK
    );
    block(&server, vault.id, first.id, true)?;
    block(&server, vault.id, first.id, false)?;
    refused_login(&server, &vault, &first, ErrorCode::Revoked)?;
    assert_eq!(
        code(
            server
                .http
                .get(server.vault_url(vault.id, "usage"))
                .bearer_auth(token)
                .send()?
        )?
        .1,
        ErrorCode::Revoked
    );
    Ok(())
}

#[test]
fn block_is_scoped_to_vault_and_exposes_only_opaque_device_ids_and_state() -> TestResult {
    let server = Server::start(config())?;
    let (vault, first, token) = vault_with_device(&server)?;
    let other = Vault::new()?;
    assert_eq!(
        server.put_join(other.id, &other.join, None)?.status(),
        StatusCode::CREATED
    );
    let same_id = Device::new(&other, first.id)?;
    let other_token = server.login(&other, &same_id)?;
    block(&server, vault.id, first.id, true)?;
    assert_eq!(
        devices(&server, vault.id, None)?,
        json!({"devices":[{"id":first.id.to_string(),"blocked":true}],"next_after":null})
    );
    assert_eq!(
        devices(&server, other.id, None)?,
        json!({"devices":[{"id":first.id.to_string(),"blocked":false}],"next_after":null})
    );
    assert_eq!(usage(&server, &other, &other_token)?.device_count, 1);
    server.login(&other, &same_id)?;
    assert_eq!(
        code(
            server
                .http
                .get(server.vault_url(vault.id, "heads"))
                .bearer_auth(token)
                .send()?
        )?
        .1,
        ErrorCode::Forbidden
    );
    // Join-file access has no session or device identity, and remains available.
    assert_eq!(
        server
            .http
            .get(server.vault_url(vault.id, "join"))
            .send()?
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
fn block_persists_with_admin_disabled_and_vault_recreation_clears_it() -> TestResult {
    let dir = tempfile::tempdir()?;
    let settings = Config {
        database_url: dir.path().join("server.sqlite3").display().to_string(),
        ..config()
    };
    let server = Server::start(settings.clone())?;
    let (vault, device, token) = vault_with_device(&server)?;
    block(&server, vault.id, device.id, true)?;
    drop(server);
    let disabled = Server::start(Config {
        admin_token: None,
        ..settings.clone()
    })?;
    denied_routes(&disabled, vault.id, device.id, &token)?;
    refused_login(&disabled, &vault, &device, ErrorCode::Forbidden)?;
    assert_eq!(
        code(change(
            &disabled,
            vault.id,
            device.id,
            "{\"blocked\":false}"
        )?)?
        .1,
        ErrorCode::NotFound
    );
    assert_eq!(
        code(
            disabled
                .http
                .get(endpoint(&disabled, vault.id))
                .bearer_auth(ADMIN)
                .send()?
        )?
        .1,
        ErrorCode::NotFound
    );
    assert_eq!(
        code(
            disabled
                .http
                .get(url(&disabled, "/admin/devices.js"))
                .send()?
        )?
        .1,
        ErrorCode::NotFound
    );
    drop(disabled);
    let server = Server::start(settings)?;
    assert_eq!(
        devices(&server, vault.id, None)?["devices"][0]["blocked"],
        true
    );
    assert_eq!(
        server
            .http
            .delete(url(&server, &format!("/admin/api/vaults/{}", vault.id)))
            .bearer_auth(ADMIN)
            .send()?
            .status(),
        StatusCode::NO_CONTENT
    );
    assert_eq!(
        server.put_join(vault.id, &vault.join, None)?.status(),
        StatusCode::CREATED
    );
    assert_eq!(devices(&server, vault.id, None)?["devices"], json!([]));
    server.login(&vault, &device)?;
    assert_eq!(
        devices(&server, vault.id, None)?["devices"][0]["blocked"],
        false
    );
    Ok(())
}

#[test]
fn device_controls_authenticate_before_parsing_and_refuse_other_credentials() -> TestResult {
    let server = Server::start(config())?;
    let (vault, device, token) = vault_with_device(&server)?;
    for credential in [
        None,
        Some("wrong"),
        Some(REGISTRATION),
        Some(token.as_str()),
    ] {
        for mut request in [
            server.http.get(format!(
                "{}?after=private-invalid-id",
                endpoint(&server, vault.id)
            )),
            server
                .http
                .put(block_endpoint(&server, vault.id, device.id))
                .body(vec![b'x'; 1025]),
        ] {
            if let Some(credential) = credential {
                request = request.bearer_auth(credential);
            }
            let response = request.send()?;
            assert_private(&response);
            assert_eq!(code(response)?.1, ErrorCode::Unauthorized);
        }
    }
    for request in [
        server.http.put(format!(
            "{}?token={ADMIN}",
            block_endpoint(&server, vault.id, device.id)
        )),
        server
            .http
            .get(endpoint(&server, vault.id))
            .header("authorization", format!("Bearer {ADMIN}"))
            .header("authorization", "Bearer wrong"),
    ] {
        assert_eq!(code(request.send()?)?.1, ErrorCode::Unauthorized);
    }
    assert_eq!(
        server
            .http
            .post(endpoint(&server, vault.id))
            .bearer_auth(ADMIN)
            .send()?
            .status(),
        StatusCode::METHOD_NOT_ALLOWED
    );
    assert_eq!(
        server
            .http
            .get(block_endpoint(&server, vault.id, device.id))
            .bearer_auth(ADMIN)
            .send()?
            .status(),
        StatusCode::METHOD_NOT_ALLOWED
    );
    assert_eq!(
        devices(&server, vault.id, None)?["devices"][0]["blocked"],
        false
    );
    Ok(())
}

#[test]
fn invalid_device_control_inputs_never_replace_block_state_or_echo_values() -> TestResult {
    let server = Server::start(config())?;
    let (vault, device, _) = vault_with_device(&server)?;
    block(&server, vault.id, device.id, true)?;
    for body in [
        "{",
        "{}",
        "null",
        "[]",
        "{\"blocked\":null}",
        "{\"blocked\":0}",
        "{\"blocked\":\"false\"}",
        "{\"blocked\":{}}",
        "{\"blocked\":[]}",
        "{\"blocked\":false,\"private-unrecognized-field\":1}",
        "{\"blocked\":false,\"blocked\":true}",
    ] {
        let response = change(&server, vault.id, device.id, body)?;
        assert_private(&response);
        assert_eq!(code(response)?.1, ErrorCode::Invalid, "{body}");
    }
    for content_type in [None, Some("text/plain")] {
        let mut request = server
            .http
            .put(block_endpoint(&server, vault.id, device.id))
            .bearer_auth(ADMIN)
            .body("{\"blocked\":false}");
        if let Some(content_type) = content_type {
            request = request.header("content-type", content_type);
        }
        assert_eq!(code(request.send()?)?.1, ErrorCode::Invalid);
    }
    assert_eq!(
        code(change(&server, vault.id, device.id, &" ".repeat(1025))?)?.1,
        ErrorCode::TooLarge
    );
    for endpoint in [
        format!("{}/private-invalid-id/block", endpoint(&server, vault.id)),
        url(
            &server,
            &format!(
                "/admin/api/vaults/private-invalid-id/devices/{}/block",
                device.id
            ),
        ),
    ] {
        let response = server
            .http
            .put(endpoint)
            .bearer_auth(ADMIN)
            .header("content-type", "application/json")
            .body("{\"blocked\":false}")
            .send()?;
        assert_private(&response);
        assert_eq!(code(response)?.1, ErrorCode::Invalid);
    }
    for endpoint in [
        format!("{}?after=private-invalid-id", endpoint(&server, vault.id)),
        format!(
            "{}?private-unknown-query=secret",
            endpoint(&server, vault.id)
        ),
        url(&server, "/admin/api/vaults/private-invalid-id/devices"),
    ] {
        let response = server.http.get(endpoint).bearer_auth(ADMIN).send()?;
        assert_private(&response);
        assert_eq!(code(response)?.1, ErrorCode::Invalid);
    }
    let missing = DeviceId::new_random();
    for blocked in [true, false] {
        assert_eq!(
            code(change(
                &server,
                vault.id,
                missing,
                &json!({"blocked":blocked}).to_string()
            )?)?
            .1,
            ErrorCode::NotFound
        );
    }
    assert_eq!(
        code(
            server
                .http
                .get(endpoint(&server, VaultId::new_random()))
                .bearer_auth(ADMIN)
                .send()?
        )?
        .1,
        ErrorCode::NotFound
    );
    assert_eq!(
        devices(&server, vault.id, None)?["devices"][0]["blocked"],
        true
    );
    Ok(())
}

#[test]
fn device_pages_use_exclusive_sorted_cursor_without_certificates_or_names() -> TestResult {
    let server = Server::start(config())?;
    let vault = Vault::new()?;
    assert_eq!(
        server.put_join(vault.id, &vault.join, None)?.status(),
        StatusCode::CREATED
    );
    assert_eq!(
        devices(&server, vault.id, None)?,
        json!({"devices":[],"next_after":null})
    );
    let mut ids = Vec::new();
    for _ in 0..102 {
        let device = vault.device()?;
        server.login(&vault, &device)?;
        ids.push(device.id);
    }
    ids.sort_by_key(ToString::to_string);
    let first = devices(&server, vault.id, None)?;
    let expected: Vec<_> = ids
        .iter()
        .take(100)
        .map(|id| json!({"id":id.to_string(),"blocked":false}))
        .collect();
    assert_eq!(first["devices"], json!(expected));
    let cursor = ids[99];
    assert_eq!(first["next_after"], cursor.to_string());
    let second = devices(&server, vault.id, Some(cursor))?;
    let expected: Vec<_> = ids
        .iter()
        .skip(100)
        .map(|id| json!({"id":id.to_string(),"blocked":false}))
        .collect();
    assert_eq!(second, json!({"devices":expected,"next_after":null}));
    assert_eq!(
        devices(&server, vault.id, ids.last().copied())?,
        json!({"devices":[],"next_after":null})
    );
    Ok(())
}

#[test]
fn device_blocks_are_seen_across_server_instances_and_share_admin_rate_limit() -> TestResult {
    let dir = tempfile::tempdir()?;
    let settings = Config {
        database_url: if std::env::var_os("RS_PASS_TEST_POSTGRES_URL").is_some() {
            memory_config().database_url
        } else {
            dir.path().join("server.sqlite3").display().to_string()
        },
        ..config()
    };
    let first = Server::start(settings.clone())?;
    let (vault, device, token) = vault_with_device(&first)?;
    let second = Server::start(settings)?;
    block(&first, vault.id, device.id, true)?;
    denied_routes(&second, vault.id, device.id, &token)?;
    assert_eq!(
        devices(&second, vault.id, None)?["devices"][0]["blocked"],
        true
    );
    block(&second, vault.id, device.id, false)?;
    assert_eq!(usage(&first, &vault, &token)?.device_count, 1);
    let limited = Server::start(Config {
        rate_limit_per_second: 1,
        rate_limit_burst: 1,
        ..config()
    })?;
    assert_eq!(
        code(
            limited
                .http
                .get(endpoint(&limited, VaultId::new_random()))
                .bearer_auth(ADMIN)
                .send()?
        )?
        .1,
        ErrorCode::NotFound
    );
    assert_eq!(
        code(change(&limited, vault.id, device.id, "{\"blocked\":true}")?)?.1,
        ErrorCode::RateLimited
    );
    Ok(())
}

#[test]
fn failed_device_block_write_preserves_access_and_unreadable_state_fails_closed() -> TestResult {
    let dir = tempfile::tempdir()?;
    let database = dir.path().join("server.sqlite3");
    let server = Server::start(Config {
        database_url: database.display().to_string(),
        ..config()
    })?;
    let (vault, device, token) = vault_with_device(&server)?;
    let connection = rusqlite::Connection::open(database)?;
    connection.execute_batch("CREATE TRIGGER reject_device_block BEFORE UPDATE OF server_blocked ON devices BEGIN SELECT RAISE(ABORT, 'private-device-storage-error'); END;")?;
    assert_eq!(
        code(change(&server, vault.id, device.id, "{\"blocked\":true}")?)?.1,
        ErrorCode::Internal
    );
    assert_eq!(usage(&server, &vault, &token)?.device_count, 1);
    assert_eq!(
        devices(&server, vault.id, None)?["devices"][0]["blocked"],
        false
    );
    connection.execute_batch("DROP TRIGGER reject_device_block; ALTER TABLE devices RENAME COLUMN server_blocked TO unavailable;")?;
    assert_eq!(
        code(
            server
                .http
                .get(server.vault_url(vault.id, "heads"))
                .bearer_auth(token)
                .send()?
        )?
        .1,
        ErrorCode::Internal
    );
    let request = device.answer(vault.id, &server.challenge(vault.id, device.id)?, true);
    assert_eq!(
        code(server.session(vault.id, &request)?)?.1,
        ErrorCode::Internal
    );
    assert_eq!(
        code(
            server
                .http
                .get(endpoint(&server, vault.id))
                .bearer_auth(ADMIN)
                .send()?
        )?
        .1,
        ErrorCode::Internal
    );
    Ok(())
}
