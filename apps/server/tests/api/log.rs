use reqwest::StatusCode;
use rs_pass_server::Config;
use rs_pass_sync_proto::server::{self as wire, ErrorCode, Head, Heads, LogChunk};
use rs_pass_sync_proto::{Cursor, continue_log, split_frames};

use crate::support::{Device, Server, TestResult, code, memory_config, vault_with_device};

fn chunk(
    server: &Server,
    token: &str,
    vault: rs_pass_model::VaultId,
    device: &Device,
    after: u64,
) -> TestResult<LogChunk> {
    let response = server.pull(token, vault, device.id, after)?;
    assert_eq!(response.status(), StatusCode::OK);
    Ok(wire::decode(&response.bytes()?)?)
}

#[test]
fn another_transport_delivers_an_offline_authors_signed_history() -> TestResult {
    let server = Server::memory()?;
    let (vault, _, token) = vault_with_device(&server)?;
    let mut author = vault.device()?;
    let first = author.frames(3)?;
    let expected = author.cursor;
    let appended = server.mirror(&token, vault.id, &author, Cursor::START, &first)?;
    assert_eq!(appended.status(), StatusCode::OK);
    let head: wire::PushResponse = wire::decode(&appended.bytes()?)?;
    assert_eq!(head.head, expected.into());
    let retry = server.mirror(&token, vault.id, &author, Cursor::START, &first)?;
    assert_eq!(code(retry)?.2, Some(expected.into()));
    let more = author.frames(2)?;
    assert_eq!(
        server
            .mirror(&token, vault.id, &author, expected, &more)?
            .status(),
        StatusCode::OK
    );
    assert_eq!(
        chunk(&server, &token, vault.id, &author, 0)?.frames,
        [first.concat(), more.concat()].concat()
    );
    // The original author can subsequently log in and continue its exact chain normally.
    let own = server.login(&vault, &author)?;
    let at = author.cursor;
    let more = author.frames(1)?;
    assert_eq!(
        server.push(&own, vault.id, author.id, at, &more)?.status(),
        StatusCode::OK
    );
    Ok(())
}

#[test]
fn mirror_respects_signed_device_revocations_on_both_ends() -> TestResult {
    let server = Server::memory()?;
    let (vault, courier, token) = vault_with_device(&server)?;
    let mut author = vault.device()?;
    let first = author.frames(2)?;
    let at = author.cursor;
    let extra = author.frames(1)?;
    let revoked = vault.revocation(author.id, at.seq)?;
    let join = vault.next_join(|j| j.revocations.push(revoked.clone()))?;
    assert_eq!(
        server.put_join(vault.id, &join, None)?.status(),
        StatusCode::OK
    );
    assert_eq!(
        server
            .mirror(&token, vault.id, &author, Cursor::START, &first)?
            .status(),
        StatusCode::OK
    );
    assert_eq!(
        code(server.mirror(&token, vault.id, &author, at, &extra)?)?.1,
        ErrorCode::Revoked
    );
    let revoked_sender = vault.revocation(courier.id, 0)?;
    let join = vault.next_join(|j| j.revocations = vec![revoked, revoked_sender])?;
    assert_eq!(
        server.put_join(vault.id, &join, None)?.status(),
        StatusCode::OK
    );
    let mut other = vault.device()?;
    let frames = other.frames(1)?;
    assert_eq!(
        code(server.mirror(&token, vault.id, &other, Cursor::START, &frames)?)?.1,
        ErrorCode::Forbidden
    );
    Ok(())
}

#[test]
fn pushed_frames_are_listed_and_pulled_after_cursor() -> TestResult {
    let server = Server::memory()?;
    let (vault, mut device, token) = vault_with_device(&server)?;
    let heads = || -> TestResult<Heads> {
        let response =
            Server::authed(server.http.get(server.vault_url(vault.id, "heads")), &token)?;
        Ok(wire::decode(&response.bytes()?)?)
    };
    let empty = heads()?;
    assert_eq!(empty.vault_seq, 0);
    assert_eq!(empty.devices.len(), 0);
    let frames = device.frames(4)?;
    let response = server.push(&token, vault.id, device.id, Cursor::START, &frames)?;
    assert_eq!(response.status(), StatusCode::OK);
    let pushed: wire::PushResponse = wire::decode(&response.bytes()?)?;
    assert_eq!(pushed.head, Head::from(device.cursor));

    let heads = heads()?;
    assert_eq!(heads.vault_seq, 4);
    assert_eq!(heads.devices.len(), 1);
    assert_eq!(heads.devices[0].head, pushed.head);

    let all = chunk(&server, &token, vault.id, &device, 0)?;
    assert_eq!(all.first, Vec::<u8>::new());
    assert_eq!(all.frames, frames.concat());
    let tail = chunk(&server, &token, vault.id, &device, 2)?;
    assert_eq!(tail.first, frames[0]);
    assert_eq!(tail.frames, frames[2..].concat());
    let user = vault.join.user_public.signing();
    let known = cursor_at(&frames, 2)?;
    let read = continue_log(&tail.first, &tail.frames, user, vault.id, device.id, &known)?;
    assert_eq!(read.cursor, device.cursor);
    // Beyond the head: head only, the client decides it is a rollback.
    let ahead = chunk(&server, &token, vault.id, &device, 9)?;
    assert_eq!(ahead.frames, Vec::<u8>::new());
    assert_eq!(ahead.head, Head::from(device.cursor));
    Ok(())
}

#[test]
fn prune_requires_receipt_from_enrolled_device_without_frames() -> TestResult {
    use rs_pass_model::Timestamp;
    use rs_pass_sync_proto::{Checkpoint, CheckpointAck, CheckpointHead, CheckpointRef, Payload};

    let server = Server::memory()?;
    let (vault, mut author, token) = vault_with_device(&server)?;
    let frames = author.frames(32)?;
    assert_eq!(
        server
            .push(&token, vault.id, author.id, Cursor::START, &frames)?
            .status(),
        StatusCode::OK
    );
    let before = author.cursor;
    let created = Timestamp(2);
    let checkpoint = Checkpoint {
        created,
        epoch: vault.join.epoch,
        heads: vec![CheckpointHead {
            cert: author.cert.clone(),
            cursor: before,
            left_at: None,
        }],
        records: Vec::new(),
        revocations: Vec::new(),
        entries: Vec::new(),
    };
    let frame = author.frame(Payload::Checkpoint(Box::new(checkpoint)))?;
    assert_eq!(
        server
            .push(
                &token,
                vault.id,
                author.id,
                before,
                std::slice::from_ref(&frame)
            )?
            .status(),
        StatusCode::OK
    );
    let reference = CheckpointRef {
        writer: author.id,
        before,
        frame: author.cursor,
        created,
    };
    let ack = CheckpointAck::issue(&author.key, vault.id, reference, author.id, [author.id])?;
    let join = vault.next_join(|join| {
        join.checkpoint = Some(reference);
        join.checkpoint_acks = vec![ack];
    })?;
    assert_eq!(
        server.put_join(vault.id, &join, None)?.status(),
        StatusCode::OK
    );
    let silent = vault.device()?;
    let _session = server.login(&vault, &silent)?;
    let request = wire::PruneRequest {
        checkpoint: reference,
        expected: author.cursor.into(),
    };
    let url = server.vault_url(vault.id, &format!("devices/{}/prune", author.id));
    let prune = |body| Server::authed(server.http.post(&url).body(body), &token);
    assert_eq!(
        code(prune(wire::encode(&request)?)?)?.1,
        ErrorCode::Forbidden
    );
    let after = chunk(&server, &token, vault.id, &author, 0)?;
    assert_eq!(after.base, None);
    assert_eq!(&after.frames[..frames.concat().len()], frames.concat());

    let ack = CheckpointAck::issue(
        &silent.key,
        vault.id,
        reference,
        silent.id,
        [author.id, silent.id],
    )?;
    let mut joined = join;
    joined.checkpoint_acks.push(ack);
    assert_eq!(
        server.put_join(vault.id, &joined, None)?.status(),
        StatusCode::OK
    );
    let tail = author.frames(1)?;
    let body = wire::encode(&request)?;
    std::thread::scope(|scope| -> TestResult {
        let prune_status = scope.spawn(|| prune(body).expect("prune response").status());
        let response = server.push(&token, vault.id, author.id, reference.frame, &tail)?;
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(prune_status.join().expect("prune thread"), StatusCode::OK);
        Ok(())
    })?;
    let request = wire::PruneRequest {
        expected: author.cursor.into(),
        ..request
    };
    assert_eq!(prune(wire::encode(&request)?)?.status(), StatusCode::OK);
    let suffix = chunk(&server, &token, vault.id, &author, before.seq)?;
    assert_eq!(suffix.base, Some(before.into()));
    assert_eq!(suffix.head, author.cursor.into());
    assert_eq!(suffix.frames, [frame, tail.concat()].concat());
    Ok(())
}

fn cursor_at(frames: &[Vec<u8>], seq: usize) -> TestResult<Cursor> {
    let frame = frames.get(seq - 1).ok_or("no frame")?;
    Ok(rs_pass_sync_proto::frame_cursor(frame, seq as u64)?)
}

#[test]
fn large_logs_come_in_chunks() -> TestResult {
    let server = Server::start(Config {
        max_chunk_bytes: 1000,
        ..memory_config()
    })?;
    let (vault, mut device, token) = vault_with_device(&server)?;
    let frames = device.frames(12)?;
    server.push(&token, vault.id, device.id, Cursor::START, &frames)?;
    let (mut after, mut pulled, mut rounds) = (0u64, Vec::new(), 0);
    while after < 12 {
        let part = chunk(&server, &token, vault.id, &device, after)?;
        let got = split_frames(&part.frames)?.len();
        assert!(got >= 1 && (got == 1 || part.frames.len() <= 1000));
        pulled.extend_from_slice(&part.frames);
        after += got as u64;
        rounds += 1;
    }
    assert!(rounds > 1);
    assert_eq!(pulled, frames.concat());
    Ok(())
}

#[test]
fn multi_megabyte_frames_round_trip_under_default_limits() -> TestResult {
    let server = Server::memory()?;
    let (vault, mut device, token) = vault_with_device(&server)?;
    let frames = device.frames_sized(3, 3 * 1024 * 1024)?;
    let response = server.push(&token, vault.id, device.id, Cursor::START, &frames)?;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        chunk(&server, &token, vault.id, &device, 0)?.frames,
        frames.concat()
    );
    Ok(())
}

#[test]
fn push_on_stale_head_is_diverged_with_current_head() -> TestResult {
    let server = Server::memory()?;
    let (vault, mut device, token) = vault_with_device(&server)?;
    let first = device.frames(2)?;
    server.push(&token, vault.id, device.id, Cursor::START, &first)?;
    let head = device.cursor;
    let more = device.frames(1)?;
    let stale = server.push(&token, vault.id, device.id, Cursor::START, &more)?;
    assert_eq!(
        code(stale)?,
        (StatusCode::CONFLICT, ErrorCode::Diverged, Some(head.into()))
    );
    assert_eq!(
        server
            .push(&token, vault.id, device.id, head, &more)?
            .status(),
        StatusCode::OK
    );
    Ok(())
}

#[test]
fn garbage_and_foreign_frames_are_refused() -> TestResult {
    let server = Server::memory()?;
    let (vault, mut device, token) = vault_with_device(&server)?;
    let garbage = vec![vec![9, 0, 0, 0, 1, 2, 3]];
    let response = server.push(&token, vault.id, device.id, Cursor::START, &garbage)?;
    assert_eq!(code(response)?.1, ErrorCode::Invalid);
    let mut frames = device.frames(2)?;
    let last = frames.last_mut().ok_or("frame")?;
    let at = last.len() - 70;
    last[at] ^= 1;
    let response = server.push(&token, vault.id, device.id, Cursor::START, &frames)?;
    assert_eq!(code(response)?.1, ErrorCode::Invalid);
    // A chain that skips frame 2.
    let skipping = [frames[0].clone(), device.frames(1)?.concat()];
    let response = server.push(&token, vault.id, device.id, Cursor::START, &skipping)?;
    assert_eq!(code(response)?.1, ErrorCode::Invalid);
    Ok(())
}

#[test]
fn first_frame_must_carry_login_certificate() -> TestResult {
    let server = Server::memory()?;
    let (vault, device, token) = vault_with_device(&server)?;
    // Same device id, other key, also certified by the user.
    let mut twin = Device::new(&vault, device.id)?;
    let frames = twin.frames(2)?;
    let response = server.push(&token, vault.id, device.id, Cursor::START, &frames)?;
    assert_eq!(code(response)?.1, ErrorCode::Forbidden);
    Ok(())
}

#[test]
fn frames_past_revocation_are_refused() -> TestResult {
    let server = Server::memory()?;
    let (vault, mut device, token) = vault_with_device(&server)?;
    let frames = device.frames(2)?;
    server.push(&token, vault.id, device.id, Cursor::START, &frames)?;
    let head = device.cursor;
    let revoked = vault.next_join(|j| {
        j.revocations = vec![vault.revocation(device.id, 2).expect("revocation")];
    })?;
    server.put_join(vault.id, &revoked, None)?;
    let more = device.frames(1)?;
    let response = server.push(&token, vault.id, device.id, head, &more)?;
    assert_eq!(
        code(response)?,
        (StatusCode::FORBIDDEN, ErrorCode::Revoked, None)
    );
    // Frames up to accepted_until stay readable to a device still authorized.
    let reader = vault.device()?;
    let reader_token = server.login(&vault, &reader)?;
    assert_eq!(
        chunk(&server, &reader_token, vault.id, &device, 0)?.frames,
        frames.concat()
    );
    Ok(())
}

#[test]
fn log_survives_restart_on_file_database() -> TestResult {
    let dir = tempfile::tempdir()?;
    let config = || Config {
        database_url: dir.path().join("server.sqlite3").display().to_string(),
        ..Config::default()
    };
    let server = Server::start(config())?;
    let (vault, mut device, token) = vault_with_device(&server)?;
    server.push(
        &token,
        vault.id,
        device.id,
        Cursor::START,
        &device.frames(3)?,
    )?;
    drop(server);
    let server = Server::start(config())?;
    let token = server.login(&vault, &device)?;
    let heads = Server::authed(server.http.get(server.vault_url(vault.id, "heads")), &token)?;
    let heads: Heads = wire::decode(&heads.bytes()?)?;
    assert_eq!(
        heads.devices.first().map(|d| d.head),
        Some(device.cursor.into())
    );
    Ok(())
}
