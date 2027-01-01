use std::time::Instant;

use reqwest::StatusCode;
use rs_pass_crypto::{SigningKey, UserKeyset, UserPublicKey};
use rs_pass_model::Timestamp;
use rs_pass_server::Config;
use rs_pass_sync_proto::membership::{Entry, MemberKey, Membership, Op};
use rs_pass_sync_proto::server::ErrorCode;

use crate::support::{Server, TestResult, Vault, code, memory_config};

#[test]
fn health_answers_after_database_round_trip() -> TestResult {
    let server = Server::memory()?;
    let response = server.http.get(server.url("health")).send()?;
    assert_eq!(response.status(), StatusCode::OK);
    Ok(())
}

#[test]
fn healthcheck_command_reports_running_server() -> TestResult {
    let server = Server::memory()?;
    // A proxy nobody listens on: the check must not go through it.
    let dead = format!(
        "http://{}",
        std::net::TcpListener::bind("127.0.0.1:0")?.local_addr()?
    );
    let check = |listen: String| {
        assert_cmd::Command::cargo_bin("rs-pass-server")
            .expect("binary")
            .arg("healthcheck")
            .env("RS_PASS_SERVER_LISTEN", listen)
            .env_remove("RS_PASS_SERVER_CONFIG")
            .envs(["HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY"].map(|v| (v, &dead)))
            .env_remove("NO_PROXY")
            .env_remove("no_proxy")
            .assert()
    };
    let output = check(server.addr.to_string())
        .success()
        .get_output()
        .clone();
    assert_eq!(output.stdout, [] as [u8; 0]);
    assert_eq!(output.stderr, [] as [u8; 0]);
    let addr = server.addr;
    drop(server);
    let output = check(addr.to_string()).code(1).get_output().clone();
    assert!(String::from_utf8(output.stderr)?.contains("[SRV-HEALTHCHECK-HTTP]"));
    Ok(())
}

#[test]
fn created_join_file_reads_back_unchanged() -> TestResult {
    let server = Server::memory()?;
    let vault = Vault::new()?;
    let missing = server.http.get(server.vault_url(vault.id, "join")).send()?;
    assert_eq!(code(missing)?.1, ErrorCode::NotFound);
    let created = server.put_join(vault.id, &vault.join, None)?;
    assert_eq!(created.status(), StatusCode::CREATED);
    let read = server.http.get(server.vault_url(vault.id, "join")).send()?;
    assert_eq!(read.status(), StatusCode::OK);
    assert_eq!(read.bytes()?.to_vec(), vault.join.to_cbor()?);
    Ok(())
}

#[test]
fn join_signed_by_foreign_key_is_refused() -> TestResult {
    let server = Server::memory()?;
    let vault = Vault::new()?;
    let stranger = Vault::new()?;
    // Create: signature must verify under the join's own user key.
    let mut forged = vault.join.clone();
    forged.user_public = stranger.join.user_public.clone();
    let response = server.put_join(vault.id, &forged, None)?;
    assert_eq!(code(response)?.1, ErrorCode::Forbidden);
    // Replace: signature must verify under the stored user key.
    server.put_join(vault.id, &vault.join, None)?;
    let response = server.put_join(vault.id, &stranger.join, None)?;
    assert_eq!(code(response)?.1, ErrorCode::Forbidden);
    Ok(())
}

#[test]
fn replace_keeps_epoch_and_revocations() -> TestResult {
    let server = Server::memory()?;
    let vault = Vault::new()?;
    server.put_join(vault.id, &vault.join, None)?;
    let gone = vault.device()?;
    let revoked = vault.next_join(|j| {
        j.epoch = 2;
        j.revocations = vec![vault.revocation(gone.id, 0).expect("revocation")];
    })?;
    assert_eq!(
        server.put_join(vault.id, &revoked, None)?.status(),
        StatusCode::OK
    );
    // Replaying the original (epoch 1, no revocation) is refused.
    let replay = server.put_join(vault.id, &vault.join, None)?;
    assert_eq!(
        code(replay)?,
        (StatusCode::CONFLICT, ErrorCode::JoinConflict, None)
    );
    let dropped = vault.next_join(|j| j.epoch = 3)?;
    assert_eq!(
        code(server.put_join(vault.id, &dropped, None)?)?.1,
        ErrorCode::JoinConflict
    );
    // Same content again is fine.
    assert_eq!(
        server.put_join(vault.id, &revoked, None)?.status(),
        StatusCode::OK
    );
    Ok(())
}

#[test]
fn registration_token_gates_vault_creation_only() -> TestResult {
    let server = Server::start(Config {
        registration_token: Some("let-me-in".into()),
        ..memory_config()
    })?;
    let vault = Vault::new()?;
    let none = server.put_join(vault.id, &vault.join, None)?;
    assert_eq!(
        code(none)?,
        (StatusCode::FORBIDDEN, ErrorCode::RegistrationRequired, None)
    );
    let wrong = server.put_join(vault.id, &vault.join, Some("let-me-out"))?;
    assert_eq!(code(wrong)?.1, ErrorCode::RegistrationRequired);
    let right = server.put_join(vault.id, &vault.join, Some("let-me-in"))?;
    assert_eq!(right.status(), StatusCode::CREATED);
    let next = vault.next_join(|j| j.epoch = 2)?;
    assert_eq!(
        server.put_join(vault.id, &next, None)?.status(),
        StatusCode::OK
    );
    Ok(())
}

#[test]
fn malformed_join_file_is_invalid() -> TestResult {
    let server = Server::memory()?;
    let url = server.vault_url(rs_pass_model::VaultId::new_random(), "join");
    let response = server.http.put(url).body(vec![0xff, 0x00]).send()?;
    assert_eq!(code(response)?.1, ErrorCode::Invalid);
    Ok(())
}

/// Self-signed geneses claiming `vault`'s creator id; `distinct` gives each its own key.
fn foreign_geneses(vault: &Vault, count: i64, distinct: bool) -> TestResult<Vec<Entry>> {
    let stranger = UserKeyset::generate()?;
    let xwing = stranger.public_key()?.xwing_bytes();
    let user_id = vault.join.user_id;
    (0..count)
        .map(|i| {
            let fresh;
            let key = if distinct {
                fresh = SigningKey::generate()?;
                &fresh
            } else {
                stranger.signing_key()
            };
            let public = UserPublicKey::from_parts(&xwing, &key.verifying_key().to_bytes())?;
            let op = Op::Genesis(MemberKey { user_id, public });
            Ok(Entry::sign(
                key,
                vault.id,
                Vec::new(),
                user_id,
                op,
                Timestamp(i),
            )?)
        })
        .collect()
}

/// Refused with `409` at the cost of one fold of the entries, not one per genesis (minutes
/// for 1024). Bound relative to a fold timed here, so machine load scales both.
#[test]
fn replace_with_many_geneses_folds_once() -> TestResult {
    let server = Server::memory()?;
    let vault = Vault::new()?;
    server.put_join(vault.id, &vault.join, None)?;
    let mut join = vault.join.clone();
    join.entries = foreign_geneses(&vault, 1024, false)?;
    let start = Instant::now();
    let set = Membership::from_entries(join.entries.iter().cloned())?;
    let _roster = set.fold(vault.id, vault.join.user_public.signing());
    let fold = start.elapsed();
    let start = Instant::now();
    let response = server.put_join(vault.id, &join, None)?;
    assert_eq!(code(response)?.1, ErrorCode::JoinConflict);
    let request = start.elapsed();
    assert!(
        request < fold * 16,
        "request {request:?}, one fold {fold:?}"
    );
    Ok(())
}

/// The bound on anchors tried: `acl::anchor_tests` (a wall-clock bound here was load-sensitive).
#[test]
fn create_with_only_foreign_geneses_conflicts() -> TestResult {
    let server = Server::memory()?;
    let vault = Vault::new()?;
    let join = vault.next_join(|j| {
        j.entries = foreign_geneses(&vault, 16, true).expect("entries");
    })?;
    let response = server.put_join(vault.id, &join, None)?;
    assert_eq!(code(response)?.1, ErrorCode::JoinConflict);
    Ok(())
}
