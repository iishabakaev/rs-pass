//! Operator deletion of a server copy, including its authentication state.

use reqwest::StatusCode;
use rs_pass_model::VaultId;
use rs_pass_server::Config;
use rs_pass_sync_proto::Cursor;
use rs_pass_sync_proto::server::{self as wire, AuditPage, ErrorCode};

use crate::admin::{self, ADMIN, REGISTRATION, assert_private, overview, url};
use crate::support::{Device, Server, TestResult, Vault, code, memory_config, vault_with_device};

fn config() -> Config {
    Config {
        database_url: memory_config().database_url,
        rate_limit_per_second: 0,
        ..admin::config()
    }
}

fn endpoint(server: &Server, vault: VaultId) -> String {
    url(server, &format!("/admin/api/vaults/{vault}"))
}

fn populated_vault(server: &Server) -> TestResult<(Vault, Device, String)> {
    let vault = Vault::new()?;
    assert_eq!(
        server
            .put_join(vault.id, &vault.join, Some(REGISTRATION))?
            .status(),
        StatusCode::CREATED
    );
    let mut device = vault.device()?;
    let token = server.login(&vault, &device)?;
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
    Ok((vault, device, token))
}

fn assert_fresh_copy(server: &Server, id: VaultId) -> TestResult {
    let mut replacement = Vault::new()?;
    replacement.id = id;
    assert_eq!(
        code(server.put_join(replacement.id, &replacement.join, None)?)?.1,
        ErrorCode::RegistrationRequired
    );
    assert_eq!(
        server
            .put_join(replacement.id, &replacement.join, Some(REGISTRATION))?
            .status(),
        StatusCode::CREATED
    );
    let new_device = replacement.device()?;
    let new_token = server.login(&replacement, &new_device)?;
    let response = server
        .http
        .get(server.vault_url(id, "audit"))
        .bearer_auth(&new_token)
        .send()?;
    assert_eq!(response.status(), StatusCode::OK);
    let audit: AuditPage = wire::decode(&response.bytes()?)?;
    assert_eq!(audit.entries, [] as [wire::AuditEntry; 0]);
    let response = server
        .http
        .get(server.vault_url(id, "usage"))
        .bearer_auth(&new_token)
        .send()?;
    let usage: wire::VaultUsage = wire::decode(&response.bytes()?)?;
    assert_eq!(usage.device_count, 1);
    assert_eq!(usage.stored_bytes, replacement.join.to_cbor()?.len() as u64);
    Ok(())
}

#[test]
fn operator_deletes_selected_copy_and_recreation_uses_fresh_authority() -> TestResult {
    let server = Server::start(Config {
        registration_token: Some(REGISTRATION.into()),
        ..config()
    })?;
    let (vault, device, token) = populated_vault(&server)?;
    let (other, other_device, other_token) = populated_vault(&server)?;
    let challenge = server.challenge(vault.id, device.id)?;
    let before = overview(&server)?;
    let row = before["vaults"]
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["id"] == vault.id.to_string())
        .unwrap();
    let response = server
        .http
        .delete(endpoint(&server, vault.id))
        .bearer_auth(ADMIN)
        .send()?;
    assert_private(&response);
    assert_eq!(response.status(), StatusCode::NO_CONTENT);
    assert!(response.bytes()?.is_empty());
    assert_eq!(
        server
            .http
            .get(server.vault_url(vault.id, "join"))
            .send()?
            .status(),
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        code(
            server
                .http
                .get(server.vault_url(vault.id, "usage"))
                .bearer_auth(&token)
                .send()?
        )?
        .1,
        ErrorCode::Unauthorized
    );
    assert_eq!(
        code(server.session(vault.id, &device.answer(vault.id, &challenge, false))?)?.1,
        ErrorCode::Unauthorized
    );
    assert_eq!(
        code(
            server
                .http
                .delete(endpoint(&server, vault.id))
                .bearer_auth(ADMIN)
                .send()?
        )?
        .1,
        ErrorCode::NotFound
    );
    let after = overview(&server)?;
    assert!(
        !after["vaults"]
            .as_array()
            .unwrap()
            .iter()
            .any(|row| row["id"] == vault.id.to_string())
    );
    for field in ["stored_bytes", "devices", "active_sessions"] {
        assert_eq!(
            after["totals"][field].as_u64().unwrap(),
            before["totals"][field].as_u64().unwrap() - row[field].as_u64().unwrap()
        );
    }
    assert_eq!(
        after["totals"]["vaults"].as_u64().unwrap(),
        before["totals"]["vaults"].as_u64().unwrap() - 1
    );
    let other_row = |data: &serde_json::Value| {
        data["vaults"]
            .as_array()
            .unwrap()
            .iter()
            .find(|row| row["id"] == other.id.to_string())
            .cloned()
    };
    assert_eq!(other_row(&before), other_row(&after));
    assert_eq!(
        server
            .pull(&other_token, other.id, other_device.id, 0)?
            .status(),
        StatusCode::OK
    );
    assert_fresh_copy(&server, vault.id)?;
    Ok(())
}

#[test]
fn vault_deletion_requires_a_single_operator_header_and_delete_method() -> TestResult {
    let server = Server::start(config())?;
    let (vault, _, token) = vault_with_device(&server)?;
    let endpoint = endpoint(&server, vault.id);
    for credential in [
        None,
        Some("wrong"),
        Some(token.as_str()),
        Some(REGISTRATION),
    ] {
        let mut request = server.http.delete(&endpoint);
        if let Some(credential) = credential {
            request = request.bearer_auth(credential);
        }
        let response = request.send()?;
        assert_private(&response);
        assert_eq!(code(response)?.1, ErrorCode::Unauthorized);
    }
    for request in [
        server.http.delete(format!("{endpoint}?token={ADMIN}")),
        server
            .http
            .delete(&endpoint)
            .header("authorization", format!("Bearer {ADMIN}"))
            .header("authorization", "Bearer wrong"),
    ] {
        assert_eq!(code(request.send()?)?.1, ErrorCode::Unauthorized);
    }
    let response = server.http.get(&endpoint).bearer_auth(ADMIN).send()?;
    assert_private(&response);
    assert_eq!(response.status(), StatusCode::METHOD_NOT_ALLOWED);
    assert_eq!(
        server
            .http
            .get(server.vault_url(vault.id, "usage"))
            .bearer_auth(token)
            .send()?
            .status(),
        StatusCode::OK
    );
    Ok(())
}

#[test]
fn vault_deletion_handles_missing_disabled_and_invalid_ids_privately() -> TestResult {
    let server = Server::start(config())?;
    let response = server
        .http
        .delete(endpoint(&server, VaultId::new_random()))
        .bearer_auth(ADMIN)
        .send()?;
    assert_private(&response);
    assert_eq!(code(response)?.1, ErrorCode::NotFound);
    let invalid = url(&server, "/admin/api/vaults/private-invalid-id");
    for (credential, expected) in [
        (None, ErrorCode::Unauthorized),
        (Some(ADMIN), ErrorCode::Invalid),
    ] {
        let mut request = server.http.delete(&invalid);
        if let Some(credential) = credential {
            request = request.bearer_auth(credential);
        }
        let response = request.send()?;
        assert_private(&response);
        assert_eq!(code(response)?.1, expected);
    }
    let disabled = Server::start(Config {
        admin_token: None,
        ..config()
    })?;
    let response = disabled
        .http
        .delete(endpoint(&disabled, VaultId::new_random()))
        .bearer_auth(ADMIN)
        .send()?;
    assert_private(&response);
    assert_eq!(code(response)?.1, ErrorCode::NotFound);
    Ok(())
}

fn stored_rows(connection: &rusqlite::Connection, vault: VaultId) -> TestResult<Vec<u64>> {
    [
        "frames",
        "devices",
        "sessions",
        "challenges",
        "audit",
        "vaults",
    ]
    .into_iter()
    .map(|table| {
        let column = if table == "vaults" { "id" } else { "vault_id" };
        Ok(connection.query_row(
            &format!("SELECT COUNT(*) FROM {table} WHERE {column} = ?1"),
            [vault.as_bytes()],
            |row| row.get(0),
        )?)
    })
    .collect()
}

#[test]
fn storage_failure_rolls_back_all_rows_and_success_removes_only_selected_rows() -> TestResult {
    let dir = tempfile::tempdir()?;
    let database = dir.path().join("server.sqlite3");
    let server = Server::start(Config {
        database_url: database.display().to_string(),
        ..config()
    })?;
    let (vault, device, token) = populated_vault(&server)?;
    let (other, other_device, _) = populated_vault(&server)?;
    server.challenge(vault.id, device.id)?;
    server.challenge(other.id, other_device.id)?;
    let connection = rusqlite::Connection::open(database)?;
    let before = stored_rows(&connection, vault.id)?;
    let other_before = stored_rows(&connection, other.id)?;
    assert!(before.iter().all(|count| *count > 0));
    connection.execute_batch("CREATE TRIGGER reject_vault_delete BEFORE DELETE ON vaults BEGIN SELECT RAISE(ABORT, 'private-vault-storage-error'); END;")?;
    let response = server
        .http
        .delete(endpoint(&server, vault.id))
        .bearer_auth(ADMIN)
        .send()?;
    assert_private(&response);
    assert_eq!(code(response)?.1, ErrorCode::Internal);
    assert_eq!(stored_rows(&connection, vault.id)?, before);
    assert_eq!(stored_rows(&connection, other.id)?, other_before);
    assert_eq!(
        server
            .http
            .get(server.vault_url(vault.id, "usage"))
            .bearer_auth(token)
            .send()?
            .status(),
        StatusCode::OK
    );
    connection.execute_batch("DROP TRIGGER reject_vault_delete;")?;
    assert_eq!(
        server
            .http
            .delete(endpoint(&server, vault.id))
            .bearer_auth(ADMIN)
            .send()?
            .status(),
        StatusCode::NO_CONTENT
    );
    assert_eq!(stored_rows(&connection, vault.id)?, vec![0; 6]);
    assert_eq!(stored_rows(&connection, other.id)?, other_before);
    Ok(())
}

#[test]
fn vault_deletion_shares_the_admin_api_rate_limit() -> TestResult {
    let server = Server::start(Config {
        rate_limit_per_second: 1,
        rate_limit_burst: 1,
        ..config()
    })?;
    let endpoint = endpoint(&server, VaultId::new_random());
    assert_eq!(
        code(server.http.delete(&endpoint).bearer_auth(ADMIN).send()?)?.1,
        ErrorCode::NotFound
    );
    let response = server.http.delete(&endpoint).bearer_auth(ADMIN).send()?;
    assert_private(&response);
    assert_eq!(code(response)?.1, ErrorCode::RateLimited);
    assert_eq!(
        code(
            server
                .http
                .get(url(&server, "/admin/api/overview"))
                .bearer_auth(ADMIN)
                .send()?
        )?
        .1,
        ErrorCode::RateLimited
    );
    Ok(())
}
