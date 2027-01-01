//! Seed an empty mirror only after establishing the certified original base.

use axum::body::Body;
use axum::extract::{Path, State};
use rs_pass_sync_proto::server::{ErrorCode, SeedLogRequest};
use rs_pass_sync_proto::{Cursor, DeviceCert, continue_log};

use super::ids;
use crate::acl::VaultAuthority;
use crate::app::App;
use crate::reply::{ApiError, ApiResult, Cbor, decode, read_body};
use crate::session::{Auth, vault_join};
use crate::store::SeedLog;

pub(crate) async fn seed_log(
    State(app): State<App>,
    auth: Auth,
    Path((vault, device)): Path<(String, String)>,
    body: Body,
) -> ApiResult<Cbor<bool>> {
    let (vault, device) = ids(&vault, &device)?;
    let sender = auth.require_vault(vault)?.device;
    let current = vault_join(&app, vault).await?;
    let authority = VaultAuthority::new(vault, &current.join, current.anchor)?;
    let sender = app
        .store
        .device(vault, sender)
        .await?
        .ok_or(ApiError::new(ErrorCode::Forbidden))?;
    let cert = DeviceCert::from_cbor(&sender.cert).map_err(invalid)?;
    if !authority.may_write(&cert) {
        return Err(ErrorCode::Forbidden.into());
    }
    let request: SeedLogRequest = decode(&read_body(body, app.config.max_body_bytes).await?)?;
    let roster = match &authority {
        VaultAuthority::Key(_) => None,
        VaultAuthority::Roster(roster) => Some(roster.as_ref()),
    };
    let (reference, snapshot, _) = request
        .proof
        .verify(vault, &current.join, roster)
        .map_err(invalid)?;
    let head = snapshot
        .heads
        .iter()
        .find(|head| head.cert.device_id == device)
        .ok_or(ApiError::new(ErrorCode::Forbidden))?;
    let first = continue_log(
        &[],
        &request.first,
        &authority,
        vault,
        device,
        &Cursor::START,
    )
    .map_err(invalid)?;
    let authorized = request.base == head.cursor.into()
        || (device == reference.writer && request.base == reference.frame.into());
    if !authorized
        || request.base.seq < 2
        || first.cursor.seq != 1
        || first.cert.as_ref() != Some(&head.cert)
    {
        return Err(ErrorCode::Invalid.into());
    }
    let seed = SeedLog {
        vault,
        device,
        join_version: current.version,
        cert: head.cert.to_cbor().map_err(invalid)?,
        first: request.first,
        first_cursor: first.cursor.into(),
        base: request.base,
        proof: request.proof.to_cbor().map_err(invalid)?,
        coverage: snapshot
            .heads
            .iter()
            .map(|head| {
                let id = head.cert.device_id;
                (
                    id,
                    if id == reference.writer {
                        reference.frame
                    } else {
                        head.cursor
                    }
                    .into(),
                )
            })
            .collect(),
        device_limit: app.config.max_devices_per_vault,
        quota: app.config.vault_quota_bytes,
    };
    if !app.store.seed_log(seed).await? {
        return Err(ErrorCode::Diverged.into());
    }
    Ok(Cbor(true))
}

fn invalid(_: rs_pass_sync_proto::Error) -> ApiError {
    ApiError::new(ErrorCode::Invalid)
}
