use reqwest::StatusCode;
use rs_pass_server::Config;
use rs_pass_sync_proto::Cursor;
use rs_pass_sync_proto::server::ErrorCode;

use crate::support::{
    Server, TestResult, Vault, code, create_with_device, memory_config, vault_with_device,
};

fn len(frames: &[Vec<u8>]) -> usize {
    frames.iter().map(Vec::len).sum()
}

fn quota_refused(response: reqwest::blocking::Response) -> TestResult {
    assert_eq!(
        code(response)?,
        (StatusCode::INSUFFICIENT_STORAGE, ErrorCode::Quota, None)
    );
    Ok(())
}

#[test]
fn vault_quota_refuses_push() -> TestResult {
    let vault = Vault::new()?;
    let server = Server::start(Config {
        vault_quota_bytes: vault.join.to_cbor()?.len() as u64 + 1500,
        ..memory_config()
    })?;
    let (vault, mut device, token) = create_with_device(&server, vault)?;
    let frames = device.frames(2)?;
    assert_eq!(
        server
            .push(&token, vault.id, device.id, Cursor::START, &frames)?
            .status(),
        StatusCode::OK
    );
    let head = device.cursor;
    let more = device.frames(4)?;
    quota_refused(server.push(&token, vault.id, device.id, head, &more)?)
}

#[test]
fn mirror_registers_an_author_only_when_its_frames_fit() -> TestResult {
    let vault = Vault::new()?;
    let mut author = vault.device()?;
    let small = author.frames(2)?;
    let quota = vault.join.to_cbor()?.len() + len(&small);
    let server = Server::start(Config {
        max_devices_per_vault: 2,
        vault_quota_bytes: quota as u64,
        ..memory_config()
    })?;
    let (vault, _, token) = create_with_device(&server, vault)?;
    let before = crate::usage::usage(&server, &vault, &token)?;
    let mut other = vault.device()?;
    let large = other.frames_sized(2, quota)?;
    quota_refused(server.mirror(&token, vault.id, &other, Cursor::START, &large)?)?;
    assert_eq!(crate::usage::usage(&server, &vault, &token)?, before);
    let accepted = server.mirror(&token, vault.id, &author, Cursor::START, &small)?;
    assert_eq!(accepted.status(), StatusCode::OK);
    let after = crate::usage::usage(&server, &vault, &token)?;
    assert_eq!(after.device_count, 2);
    assert_eq!(after.stored_bytes, quota as u64);
    let third = server.mirror(&token, vault.id, &other, Cursor::START, &large[..1])?;
    quota_refused(third)?;
    assert_eq!(crate::usage::usage(&server, &vault, &token)?, after);
    Ok(())
}

#[test]
fn join_file_counts_toward_vault_quota() -> TestResult {
    let vault = Vault::new()?;
    let mut device = vault.device()?;
    let first = device.frames(2)?;
    let after_first = device.cursor;
    let next = device.frames(1)?;
    // Exactly the join file and all three frames.
    let quota = vault.join.to_cbor()?.len() + len(&first) + len(&next);
    let server = Server::start(Config {
        vault_quota_bytes: quota as u64,
        ..memory_config()
    })?;
    let grown = |extra: usize| vault.next_join(|j| j.wrapped_keyset.resize(3 + extra, 0));
    let oversized = Vault::new()?;
    let oversized_join = oversized.next_join(|j| j.wrapped_keyset = vec![0; quota])?;
    quota_refused(server.put_join(oversized.id, &oversized_join, None)?)?;

    assert_eq!(
        server.put_join(vault.id, &vault.join, None)?.status(),
        StatusCode::CREATED
    );
    let token = server.login(&vault, &device)?;
    let pushed = server.push(&token, vault.id, device.id, Cursor::START, &first)?;
    assert_eq!(pushed.status(), StatusCode::OK);
    // A replaced join file's size replaces the old one: repeated replaces do not add up.
    for _ in 0..2 {
        assert_eq!(
            server.put_join(vault.id, &vault.join, None)?.status(),
            StatusCode::OK
        );
    }
    quota_refused(server.put_join(vault.id, &grown(len(&next) + 1)?, None)?)?;
    assert_eq!(
        server.put_join(vault.id, &grown(1)?, None)?.status(),
        StatusCode::OK
    );
    quota_refused(server.push(&token, vault.id, device.id, after_first, &next)?)?;
    assert_eq!(
        server.put_join(vault.id, &vault.join, None)?.status(),
        StatusCode::OK
    );
    let pushed = server.push(&token, vault.id, device.id, after_first, &next)?;
    assert_eq!(pushed.status(), StatusCode::OK);
    Ok(())
}

#[test]
fn device_and_vault_limits() -> TestResult {
    let server = Server::start(Config {
        max_devices_per_vault: 1,
        max_vaults: 1,
        // Own database: the vault count must start at zero.
        database_url: "sqlite::memory:".to_owned(),
        ..Config::default()
    })?;
    let (vault, _, _) = vault_with_device(&server)?;
    let second = vault.device()?;
    let request = second.answer(vault.id, &server.challenge(vault.id, second.id)?, true);
    assert_eq!(
        code(server.session(vault.id, &request)?)?.1,
        ErrorCode::Quota
    );
    let other = Vault::new()?;
    assert_eq!(
        code(server.put_join(other.id, &other.join, None)?)?.1,
        ErrorCode::Quota
    );
    Ok(())
}

#[test]
fn oversized_body_is_too_large() -> TestResult {
    let server = Server::start(Config {
        max_body_bytes: 2000,
        ..memory_config()
    })?;
    let (vault, mut device, token) = vault_with_device(&server)?;
    let frames = device.frames(12)?;
    let response = server.push(&token, vault.id, device.id, Cursor::START, &frames)?;
    assert_eq!(
        code(response)?,
        (StatusCode::PAYLOAD_TOO_LARGE, ErrorCode::TooLarge, None)
    );
    Ok(())
}

#[test]
fn unauthenticated_routes_are_rate_limited_per_ip() -> TestResult {
    let server = Server::start(Config {
        rate_limit_per_second: 1,
        rate_limit_burst: 2,
        ..memory_config()
    })?;
    let url = server.vault_url(rs_pass_model::VaultId::new_random(), "join");
    for _ in 0..2 {
        assert_eq!(
            server.http.get(&url).send()?.status(),
            StatusCode::NOT_FOUND
        );
    }
    let limited = server.http.get(&url).send()?;
    assert_eq!(
        code(limited)?,
        (StatusCode::TOO_MANY_REQUESTS, ErrorCode::RateLimited, None)
    );
    // Health is not limited.
    assert_eq!(
        server.http.get(server.url("health")).send()?.status(),
        StatusCode::OK
    );
    Ok(())
}

#[test]
fn join_file_body_is_limited_below_the_push_limit() -> TestResult {
    let server = Server::memory()?;
    let vault = Vault::new()?;
    let sent = server
        .http
        .put(server.vault_url(vault.id, "join"))
        .body(vec![0u8; 5 * 1024 * 1024])
        .send();
    match sent {
        Ok(response) => assert_eq!(code(response)?.1, ErrorCode::TooLarge),
        // The server may answer 413 and close before the client finished sending.
        Err(e) => assert!(e.is_request(), "{e}"),
    }
    Ok(())
}
