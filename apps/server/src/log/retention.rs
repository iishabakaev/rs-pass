//! Verify current device receipts before authorizing a transactional prefix deletion.

use std::collections::BTreeMap;

use axum::body::Body;
use axum::extract::{Path, State};
use rs_pass_model::{DeviceId, VaultId};
use rs_pass_sync_proto::server::{ErrorCode, PruneRequest};
use rs_pass_sync_proto::{
    AckQuorum, Checkpoint, DeviceCert, RetainedProof, Verified, continue_log, frame_cursor,
};

use super::ids;
use crate::acl::VaultAuthority;
use crate::app::App;
use crate::reply::{ApiError, ApiResult, Cbor, decode, read_body};
use crate::session::{Auth, VaultJoin, vault_join};
use crate::store::Prune;

pub(crate) async fn retained_checkpoint(
    State(app): State<App>,
    auth: Auth,
    Path(vault): Path<String>,
) -> ApiResult<Cbor<RetainedProof>> {
    let vault = crate::join::vault_id(&vault)?;
    auth.require_vault(vault)?;
    let bytes = app
        .store
        .retained_checkpoint(vault)
        .await?
        .ok_or(ApiError::new(ErrorCode::NotFound))?;
    Ok(Cbor(RetainedProof::from_cbor(&bytes).map_err(invalid)?))
}

pub(crate) async fn prune(
    State(app): State<App>,
    auth: Auth,
    Path((vault, device)): Path<(String, String)>,
    body: Body,
) -> ApiResult<Cbor<bool>> {
    let (vault, device) = ids(&vault, &device)?;
    if auth.require_vault(vault)?.device != device {
        return Err(ErrorCode::Forbidden.into());
    }
    let request: PruneRequest = decode(&read_body(body, crate::session::LOGIN_BODY_LIMIT).await?)?;
    let current = vault_join(&app, vault).await?;
    if current.join.checkpoint != Some(request.checkpoint) {
        return Err(ErrorCode::JoinConflict.into());
    }
    let authority = VaultAuthority::new(vault, &current.join, current.anchor)?;
    let (checkpoint, first, frame) = checkpoint(&app, vault, &current, &authority).await?;
    let enrolled = app.store.enrolled(vault).await?;
    verify_quorum(vault, &current, &authority, &checkpoint, &enrolled)?;
    let cut = checkpoint
        .heads
        .iter()
        .find(|head| head.cert.device_id == device)
        .ok_or(ApiError::new(ErrorCode::Forbidden))?
        .cursor;
    let proof = RetainedProof {
        join: current.join.to_cbor().map_err(invalid)?,
        first,
        frame,
        certificates: enrolled
            .iter()
            .map(|(_, bytes)| bytes.clone().into())
            .collect(),
    }
    .to_cbor()
    .map_err(invalid)?;
    let coverage = checkpoint
        .heads
        .iter()
        .map(|head| {
            let id = head.cert.device_id;
            let cursor = if id == request.checkpoint.writer {
                request.checkpoint.frame
            } else {
                head.cursor
            };
            (id, cursor.into())
        })
        .collect();
    let changed = app
        .store
        .prune(Prune {
            vault,
            device,
            join_version: current.version,
            enrolled,
            cut: cut.into(),
            expected: request.expected,
            coverage,
            proof,
        })
        .await?;
    Ok(Cbor(changed))
}

fn verify_quorum(
    vault: VaultId,
    current: &VaultJoin,
    authority: &VaultAuthority,
    checkpoint: &Verified<Checkpoint>,
    enrolled: &[(DeviceId, Vec<u8>)],
) -> ApiResult<()> {
    let mut certs = checkpoint
        .heads
        .iter()
        .map(|head| (head.cert.device_id, head.cert.clone()))
        .collect::<BTreeMap<_, _>>();
    for (device, bytes) in enrolled {
        let cert = DeviceCert::from_cbor(bytes).map_err(invalid)?;
        if cert.device_id != *device
            || certs
                .insert(*device, cert.clone())
                .is_some_and(|prior| prior != cert)
        {
            return Err(ErrorCode::Forbidden.into());
        }
    }
    AckQuorum {
        vault,
        checkpoint: current
            .join
            .checkpoint
            .ok_or(ApiError::new(ErrorCode::JoinConflict))?,
        auth: authority,
        roster: roster(authority),
        revocations: &current.join.revocations,
        enrolled: &certs,
    }
    .verify(&current.join.checkpoint_acks)
    .map_err(|_| ApiError::new(ErrorCode::Forbidden))
}

async fn checkpoint(
    app: &App,
    vault: VaultId,
    current: &VaultJoin,
    authority: &VaultAuthority,
) -> ApiResult<(Verified<Checkpoint>, Vec<u8>, Vec<u8>)> {
    let reference = current
        .join
        .checkpoint
        .ok_or(ApiError::new(ErrorCode::JoinConflict))?;
    let chunk = app
        .store
        .read_chunk(
            vault,
            reference.writer,
            reference.before.seq,
            app.config.max_chunk_bytes,
        )
        .await?
        .ok_or(ApiError::new(ErrorCode::NotFound))?;
    let read = continue_log(
        &chunk.first,
        &chunk.frames,
        authority,
        vault,
        reference.writer,
        &reference.before,
    )
    .map_err(invalid)?;
    let frame = read
        .frames
        .into_iter()
        .next()
        .ok_or(ApiError::new(ErrorCode::Invalid))?;
    let raw = read
        .raw
        .into_iter()
        .next()
        .ok_or(ApiError::new(ErrorCode::Invalid))?;
    if frame.seq != reference.frame.seq
        || frame_cursor(&raw, frame.seq).map_err(invalid)? != reference.frame
    {
        return Err(ErrorCode::Invalid.into());
    }
    let cert = read.cert.ok_or(ApiError::new(ErrorCode::Invalid))?;
    let checkpoint = frame
        .into_checkpoint(authority, roster(authority), &current.join, &cert)
        .map_err(invalid)?;
    if checkpoint.created != reference.created {
        return Err(ErrorCode::Invalid.into());
    }
    Ok((checkpoint, chunk.first, raw))
}

fn roster(authority: &VaultAuthority) -> Option<&rs_pass_sync_proto::membership::Roster> {
    match authority {
        VaultAuthority::Key(_) => None,
        VaultAuthority::Roster(roster) => Some(roster),
    }
}

fn invalid(_: rs_pass_sync_proto::Error) -> ApiError {
    ApiError::new(ErrorCode::Invalid)
}
