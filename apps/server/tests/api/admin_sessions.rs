use base64ct::{Base64UrlUnpadded, Encoding as _};
use reqwest::StatusCode;
use rs_pass_model::VaultId;
use rs_pass_server::Config;
use rs_pass_sync_proto::Cursor;
use rs_pass_sync_proto::server::{self as wire, ErrorCode, LogChunk, Session};

use crate::admin::{self, ADMIN, REGISTRATION, assert_private, overview, url};
use crate::support::{Server, TestResult, code, memory_config, vault_with_device};

fn config() -> Config {
    Config {
        database_url: memory_config().database_url,
        rate_limit_per_second: 0,
        ..admin::config()
    }
}

fn endpoint(server: &Server, vault: VaultId) -> String {
    url(server, &format!("/admin/api/vaults/{vault}/sessions"))
}

#[test]
fn operator_revokes_only_selected_vault_sessions_and_devices_can_sign_in_again() -> TestResult {
    let server = Server::start(config())?;
    let (vault, mut device, token) = vault_with_device(&server)?;
    let second_device = vault.device()?;
    let second_token = server.login(&vault, &second_device)?;
    let extra_token = server.login(&vault, &device)?;
    let (other, _, other_token) = vault_with_device(&server)?;
    let challenge = server.challenge(vault.id, device.id)?;
    let frames = device.frames(2)?;
    assert_eq!(
        server
            .push(&token, vault.id, device.id, Cursor::START, &frames)?
            .status(),
        StatusCode::OK
    );
    let before = overview(&server)?;
    let row_before = before["vaults"]
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["id"] == vault.id.to_string())
        .unwrap();
    assert_eq!(row_before["active_sessions"], 3);
    let response = server
        .http
        .delete(endpoint(&server, vault.id))
        .bearer_auth(ADMIN)
        .send()?;
    assert_private(&response);
    assert_eq!(response.status(), StatusCode::NO_CONTENT);
    assert!(response.bytes()?.is_empty());
    for old in [&token, &second_token, &extra_token] {
        let response = server
            .http
            .get(server.vault_url(vault.id, "usage"))
            .bearer_auth(old)
            .send()?;
        assert_eq!(code(response)?.1, ErrorCode::Unauthorized);
    }
    let after = overview(&server)?;
    let row_after = after["vaults"]
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["id"] == vault.id.to_string())
        .unwrap();
    let mut expected = row_before.clone();
    expected["active_sessions"] = 0.into();
    assert_eq!(row_after, &expected);
    assert_eq!(
        server
            .http
            .get(server.vault_url(other.id, "usage"))
            .bearer_auth(other_token)
            .send()?
            .status(),
        StatusCode::OK
    );
    assert_eq!(
        server
            .http
            .delete(endpoint(&server, vault.id))
            .bearer_auth(ADMIN)
            .send()?
            .status(),
        StatusCode::NO_CONTENT
    );
    let signed = device.answer(vault.id, &challenge, false);
    let response = server.session(vault.id, &signed)?;
    assert_eq!(response.status(), StatusCode::OK);
    let fresh: Session = wire::decode(&response.bytes()?)?;
    let fresh = Base64UrlUnpadded::encode_string(&fresh.token);
    let response = server.pull(&fresh, vault.id, device.id, 0)?;
    assert_eq!(response.status(), StatusCode::OK);
    let pulled: LogChunk = wire::decode(&response.bytes()?)?;
    assert_eq!(pulled.frames, frames.concat());
    assert_eq!(
        server.put_join(vault.id, &vault.join, None)?.status(),
        StatusCode::OK
    );
    Ok(())
}

#[test]
fn session_revocation_requires_operator_header_and_delete_method() -> TestResult {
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
fn session_revocation_handles_missing_disabled_and_invalid_vaults_privately() -> TestResult {
    let server = Server::start(config())?;
    let missing = endpoint(&server, VaultId::new_random());
    let response = server.http.delete(&missing).bearer_auth(ADMIN).send()?;
    assert_private(&response);
    assert_eq!(code(response)?.1, ErrorCode::NotFound);
    let invalid = url(&server, "/admin/api/vaults/private-invalid-id/sessions");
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

#[test]
fn failed_session_revocation_preserves_tokens_and_hides_storage_errors() -> TestResult {
    let dir = tempfile::tempdir()?;
    let database = dir.path().join("server.sqlite3");
    let server = Server::start(Config {
        database_url: database.display().to_string(),
        ..config()
    })?;
    let (vault, _, token) = vault_with_device(&server)?;
    let connection = rusqlite::Connection::open(database)?;
    connection.execute_batch(
        "CREATE TRIGGER reject_session_delete BEFORE DELETE ON sessions
         BEGIN SELECT RAISE(ABORT, 'private-session-storage-error'); END;",
    )?;
    let response = server
        .http
        .delete(endpoint(&server, vault.id))
        .bearer_auth(ADMIN)
        .send()?;
    assert_private(&response);
    assert_eq!(code(response)?.1, ErrorCode::Internal);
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
fn session_revocation_shares_the_admin_api_rate_limit() -> TestResult {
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
    let limited = server.http.delete(&endpoint).bearer_auth(ADMIN).send()?;
    assert_private(&limited);
    assert_eq!(code(limited)?.1, ErrorCode::RateLimited);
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
