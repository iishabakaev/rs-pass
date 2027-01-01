use std::time::Duration;

use reqwest::StatusCode;
use rs_pass_server::Config;
use rs_pass_sync_proto::server::ErrorCode;

use crate::support::{Server, TestResult, Vault, code, memory_config, vault_with_device};

/// Wait out a 1 s lifetime (the shortest the config allows).
fn outlive_one_second() {
    std::thread::sleep(Duration::from_millis(1100));
}

#[test]
fn signed_challenge_opens_session() -> TestResult {
    let server = Server::memory()?;
    let (vault, _, token) = vault_with_device(&server)?;
    let heads = Server::authed(server.http.get(server.vault_url(vault.id, "heads")), &token)?;
    assert_eq!(heads.status(), StatusCode::OK);
    Ok(())
}

#[test]
fn wrong_signature_is_unauthorized() -> TestResult {
    let server = Server::memory()?;
    let (vault, device, _) = vault_with_device(&server)?;
    let mut request = device.answer(vault.id, &server.challenge(vault.id, device.id)?, false);
    request.signature[0] ^= 1;
    let response = server.session(vault.id, &request)?;
    assert_eq!(
        code(response)?,
        (StatusCode::UNAUTHORIZED, ErrorCode::Unauthorized, None)
    );
    Ok(())
}

#[test]
fn nonce_is_single_use() -> TestResult {
    let server = Server::memory()?;
    let (vault, device, _) = vault_with_device(&server)?;
    let request = device.answer(vault.id, &server.challenge(vault.id, device.id)?, false);
    assert_eq!(server.session(vault.id, &request)?.status(), StatusCode::OK);
    assert_eq!(
        code(server.session(vault.id, &request)?)?.1,
        ErrorCode::Unauthorized
    );
    Ok(())
}

#[test]
fn nonce_is_bound_to_device() -> TestResult {
    let server = Server::memory()?;
    let (vault, device, _) = vault_with_device(&server)?;
    let other = vault.device()?;
    let challenge = server.challenge(vault.id, device.id)?;
    let request = other.answer(vault.id, &challenge, true);
    assert_eq!(
        code(server.session(vault.id, &request)?)?.1,
        ErrorCode::Unauthorized
    );
    Ok(())
}

#[test]
fn unknown_device_needs_certificate_from_vault_user() -> TestResult {
    let server = Server::memory()?;
    let (vault, _, _) = vault_with_device(&server)?;
    let device = vault.device()?;
    let bare = device.answer(vault.id, &server.challenge(vault.id, device.id)?, false);
    assert_eq!(
        code(server.session(vault.id, &bare)?)?.1,
        ErrorCode::Unauthorized
    );
    let foreign = Vault::new()?.device()?;
    let request = foreign.answer(vault.id, &server.challenge(vault.id, foreign.id)?, true);
    assert_eq!(
        code(server.session(vault.id, &request)?)?.1,
        ErrorCode::Unauthorized
    );
    Ok(())
}

#[test]
fn revoked_device_cannot_log_in() -> TestResult {
    let server = Server::memory()?;
    let (vault, device, _) = vault_with_device(&server)?;
    let revoked = vault.next_join(|j| {
        j.revocations = vec![vault.revocation(device.id, 0).expect("revocation")];
    })?;
    assert_eq!(
        server.put_join(vault.id, &revoked, None)?.status(),
        StatusCode::OK
    );
    let request = device.answer(vault.id, &server.challenge(vault.id, device.id)?, true);
    assert_eq!(
        code(server.session(vault.id, &request)?)?,
        (StatusCode::FORBIDDEN, ErrorCode::Revoked, None)
    );
    Ok(())
}

#[test]
fn challenge_for_unknown_vault_is_not_found() -> TestResult {
    let server = Server::memory()?;
    let vault = Vault::new()?;
    let device = vault.device()?;
    let body = rs_pass_sync_proto::server::encode(&rs_pass_sync_proto::server::ChallengeRequest {
        device_id: device.id,
    })?;
    let response = server
        .http
        .post(server.vault_url(vault.id, "challenge"))
        .body(body)
        .send()?;
    assert_eq!(code(response)?.1, ErrorCode::NotFound);
    Ok(())
}

#[test]
fn log_routes_need_a_session_of_that_vault() -> TestResult {
    let server = Server::memory()?;
    let (vault_a, _, token_a) = vault_with_device(&server)?;
    let (vault_b, device_b, token_b) = vault_with_device(&server)?;
    let heads = |vault, token: Option<&str>| {
        let get = server.http.get(server.vault_url(vault, "heads"));
        match token {
            Some(t) => get.bearer_auth(t).send(),
            None => get.send(),
        }
    };
    assert_eq!(code(heads(vault_a.id, None)?)?.1, ErrorCode::Unauthorized);
    assert_eq!(
        code(heads(vault_a.id, Some("AAAA"))?)?.1,
        ErrorCode::Unauthorized
    );
    assert_eq!(
        code(heads(vault_b.id, Some(&token_a))?)?,
        (StatusCode::FORBIDDEN, ErrorCode::Forbidden, None)
    );
    let pull = server.pull(&token_a, vault_b.id, device_b.id, 0)?;
    assert_eq!(code(pull)?.1, ErrorCode::Forbidden);
    // A session pushes only its own device's log.
    let mut b = vault_b.device()?;
    let frames = b.frames(1)?;
    let push = server.push(
        &token_b,
        vault_b.id,
        b.id,
        rs_pass_sync_proto::Cursor::START,
        &frames,
    )?;
    assert_eq!(code(push)?.1, ErrorCode::Forbidden);
    assert_eq!(heads(vault_a.id, Some(&token_a))?.status(), StatusCode::OK);
    Ok(())
}

#[test]
fn expired_session_is_unauthorized() -> TestResult {
    let server = Server::start(Config {
        session_ttl_secs: 1,
        ..memory_config()
    })?;
    let (vault, _, token) = vault_with_device(&server)?;
    let heads = || Server::authed(server.http.get(server.vault_url(vault.id, "heads")), &token);
    assert_eq!(heads()?.status(), StatusCode::OK);
    outlive_one_second();
    assert_eq!(
        code(heads()?)?,
        (StatusCode::UNAUTHORIZED, ErrorCode::Unauthorized, None)
    );
    Ok(())
}

#[test]
fn expired_challenge_is_refused() -> TestResult {
    let server = Server::start(Config {
        challenge_ttl_secs: 1,
        ..memory_config()
    })?;
    let (vault, device, _) = vault_with_device(&server)?;
    let request = device.answer(vault.id, &server.challenge(vault.id, device.id)?, false);
    outlive_one_second();
    assert_eq!(
        code(server.session(vault.id, &request)?)?,
        (StatusCode::UNAUTHORIZED, ErrorCode::Unauthorized, None)
    );
    Ok(())
}
