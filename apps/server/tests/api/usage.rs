use reqwest::StatusCode;
use rs_pass_server::Config;
use rs_pass_sync_proto::Cursor;
use rs_pass_sync_proto::server::{self as wire, ErrorCode, VaultUsage};

use crate::support::{Server, TestResult, Vault, code, memory_config, vault_with_device};

pub(crate) fn usage(server: &Server, vault: &Vault, token: &str) -> TestResult<VaultUsage> {
    let response = Server::authed(server.http.get(server.vault_url(vault.id, "usage")), token)?;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(response.headers()["content-type"], wire::CONTENT_TYPE);
    Ok(wire::decode(&response.bytes()?)?)
}

#[test]
fn usage_tracks_frames_join_replacement_and_registered_devices() -> TestResult {
    let quota = 32_768;
    let server = Server::start(Config {
        vault_quota_bytes: quota,
        max_devices_per_vault: 2,
        ..memory_config()
    })?;
    let (vault, mut first, token) = vault_with_device(&server)?;
    let initial = vault.join.to_cbor()?.len() as u64;
    assert_eq!(
        usage(&server, &vault, &token)?,
        VaultUsage {
            stored_bytes: initial,
            quota_bytes: quota,
            device_count: 1,
            device_limit: 2,
        }
    );
    let frames = first.frames(3)?;
    let mut added = frames.iter().map(|f| f.len() as u64).sum::<u64>();
    assert_eq!(
        server
            .push(&token, vault.id, first.id, Cursor::START, &frames)?
            .status(),
        StatusCode::OK
    );
    assert_eq!(
        usage(&server, &vault, &token)?.stored_bytes,
        initial + added
    );
    // Login alone registers a device, without adding any log bytes.
    let mut second = vault.device()?;
    let second_token = server.login(&vault, &second)?;
    assert_eq!(usage(&server, &vault, &token)?.device_count, 2);
    assert_eq!(
        usage(&server, &vault, &token)?.stored_bytes,
        initial + added
    );
    let frames = second.frames(2)?;
    added += frames.iter().map(|f| f.len() as u64).sum::<u64>();
    assert_eq!(
        server
            .push(&second_token, vault.id, second.id, Cursor::START, &frames)?
            .status(),
        StatusCode::OK
    );
    let third = vault.device()?;
    let answer = third.answer(vault.id, &server.challenge(vault.id, third.id)?, true);
    assert_eq!(
        code(server.session(vault.id, &answer)?)?.1,
        ErrorCode::Quota
    );
    assert_eq!(usage(&server, &vault, &token)?.device_count, 2);

    let grown = vault.next_join(|j| j.wrapped_keyset.resize(600, 7))?;
    for join in [&grown, &grown, &vault.join] {
        assert_eq!(
            server.put_join(vault.id, join, None)?.status(),
            StatusCode::OK
        );
        assert_eq!(
            usage(&server, &vault, &token)?.stored_bytes,
            added + join.to_cbor()?.len() as u64
        );
    }
    Ok(())
}

#[test]
fn rejected_writes_leave_usage_at_the_byte_quota() -> TestResult {
    let vault = Vault::new()?;
    let mut device = vault.device()?;
    let frames = device.frames(2)?;
    let quota = (vault.join.to_cbor()?.len() + frames.concat().len()) as u64;
    let server = Server::start(Config {
        vault_quota_bytes: quota,
        ..memory_config()
    })?;
    assert_eq!(
        server.put_join(vault.id, &vault.join, None)?.status(),
        StatusCode::CREATED
    );
    let token = server.login(&vault, &device)?;
    assert_eq!(
        server
            .push(&token, vault.id, device.id, Cursor::START, &frames)?
            .status(),
        StatusCode::OK
    );
    let full = usage(&server, &vault, &token)?;
    assert_eq!(full.stored_bytes, full.quota_bytes);
    let head = device.cursor;
    let next = device.frames(1)?;
    assert_eq!(
        code(server.push(&token, vault.id, device.id, head, &next)?)?.1,
        ErrorCode::Quota
    );
    let grown = vault.next_join(|j| j.wrapped_keyset.resize(100, 7))?;
    assert_eq!(
        code(server.put_join(vault.id, &grown, None)?)?.1,
        ErrorCode::Quota
    );
    assert_eq!(usage(&server, &vault, &token)?, full);
    Ok(())
}

#[test]
fn usage_requires_own_vault_session_and_rechecks_device_revocation() -> TestResult {
    let server = Server::memory()?;
    let (vault, first, token) = vault_with_device(&server)?;
    let url = server.vault_url(vault.id, "usage");
    assert_eq!(
        code(server.http.get(&url).send()?)?.1,
        ErrorCode::Unauthorized
    );
    let (other, _, other_token) = vault_with_device(&server)?;
    let forbidden = Server::authed(server.http.get(&url), &other_token)?;
    assert_eq!(code(forbidden)?.1, ErrorCode::Forbidden);
    let unknown = server.vault_url(rs_pass_model::VaultId::new_random(), "usage");
    let forbidden = Server::authed(server.http.get(unknown), &token)?;
    assert_eq!(code(forbidden)?.1, ErrorCode::Forbidden);

    let second = vault.device()?;
    let second_token = server.login(&vault, &second)?;
    let revocation = vault.revocation(first.id, 0)?;
    let revoked = vault.next_join(|j| j.revocations.push(revocation))?;
    assert_eq!(
        server.put_join(vault.id, &revoked, None)?.status(),
        StatusCode::OK
    );
    assert_eq!(
        code(Server::authed(server.http.get(&url), &token)?)?.1,
        ErrorCode::Revoked
    );
    let current = usage(&server, &vault, &second_token)?;
    assert_eq!(current.device_count, 2);
    assert_eq!(current.stored_bytes, revoked.to_cbor()?.len() as u64);
    // Another vault's bytes and registrations never contribute.
    assert_eq!(usage(&server, &other, &other_token)?.device_count, 1);
    Ok(())
}

#[test]
fn usage_reports_current_limits_even_when_lowered_below_existing_data() -> TestResult {
    let dir = tempfile::tempdir()?;
    let config = Config {
        database_url: dir.path().join("server.sqlite3").display().to_string(),
        ..Config::default()
    };
    let server = Server::start(config.clone())?;
    let (vault, _, token) = vault_with_device(&server)?;
    let before = usage(&server, &vault, &token)?;
    drop(server);
    let server = Server::start(Config {
        vault_quota_bytes: 0,
        max_devices_per_vault: 0,
        ..config
    })?;
    assert_eq!(
        usage(&server, &vault, &token)?,
        VaultUsage {
            quota_bytes: 0,
            device_limit: 0,
            ..before
        }
    );
    Ok(())
}
