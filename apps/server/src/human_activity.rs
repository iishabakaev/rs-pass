//! Independent human activity snapshots. No item log is changed by this endpoint.

use axum::{
    body::Body,
    extract::{Path, State},
    http::StatusCode,
    response::Response,
};
use rs_pass_model::{DeviceId, VaultId};
use rs_pass_sync_proto::{
    DeviceCert,
    activity::{ActivityPacket, MAX_ACTIVITY_PACKET},
    membership::Roster,
    server::ErrorCode,
};

use crate::acl::VaultAuthority;
use crate::app::App;
use crate::join::vault_id;
use crate::reply::{ApiError, ApiResult, Cbor, cbor_bytes, read_body};
use crate::session::{Auth, vault_join};
use crate::store::ActivityWrite;

pub(crate) async fn publish(
    State(app): State<App>,
    auth: Auth,
    Path((vault, device)): Path<(String, String)>,
    body: Body,
) -> ApiResult<Cbor<i64>> {
    let vault = vault_id(&vault)?;
    auth.require_vault(vault)?;
    let device = parse_device(&device)?;
    if device != auth.device {
        return Err(ErrorCode::Forbidden.into());
    }
    let (reader, authority, version) = check(&app, auth, device).await?;
    let roster = roster(&authority)?;
    let bytes = read_body(body, MAX_ACTIVITY_PACKET).await?;
    let packet = parse_packet(&bytes, vault, roster)?;
    if packet.cert() != &reader {
        return Err(ErrorCode::Forbidden.into());
    }
    match app
        .store
        .write_human_activity(vault, device, version, packet.version(), bytes.to_vec())
        .await?
    {
        ActivityWrite::Latest(version) => Ok(Cbor(version)),
        ActivityWrite::Conflict => Err(ErrorCode::JoinConflict.into()),
    }
}

pub(crate) async fn read(
    State(app): State<App>,
    auth: Auth,
    Path((vault, device)): Path<(String, String)>,
) -> ApiResult<Response> {
    let vault = vault_id(&vault)?;
    auth.require_vault(vault)?;
    let device = parse_device(&device)?;
    let (reader, authority, _) = check(&app, auth, device).await?;
    if device != auth.device && !authority.is_owner(&reader) {
        return Err(ErrorCode::Forbidden.into());
    }
    let bytes = app
        .store
        .human_activity(vault, device)
        .await?
        .ok_or(ApiError::new(ErrorCode::NotFound))?;
    let packet = ActivityPacket::decode(&bytes).map_err(|_| ApiError::new(ErrorCode::NotFound))?;
    if packet.vault() != vault || packet.cert().device_id != device {
        return Err(ErrorCode::NotFound.into());
    }
    if device == auth.device {
        if packet.cert() != &reader {
            return Err(ErrorCode::NotFound.into());
        }
    } else {
        packet
            .verify(vault, roster(&authority)?)
            .map_err(|_| ApiError::new(ErrorCode::NotFound))?;
    }
    Ok(cbor_bytes(StatusCode::OK, bytes))
}

fn parse_device(value: &str) -> ApiResult<DeviceId> {
    value.parse().map_err(|_| ApiError::new(ErrorCode::Invalid))
}

fn roster(authority: &VaultAuthority) -> ApiResult<&Roster> {
    match authority {
        VaultAuthority::Roster(roster) => Ok(roster),
        VaultAuthority::Key(_) => Err(ErrorCode::NotFound.into()),
    }
}

fn parse_packet(bytes: &[u8], vault: VaultId, roster: &Roster) -> ApiResult<ActivityPacket> {
    let packet = ActivityPacket::decode(bytes).map_err(|_| ApiError::new(ErrorCode::Invalid))?;
    packet
        .verify(vault, roster)
        .map_err(|_| ApiError::new(ErrorCode::Forbidden))?;
    Ok(packet)
}

async fn check(
    app: &App,
    auth: Auth,
    author: DeviceId,
) -> ApiResult<(DeviceCert, std::sync::Arc<VaultAuthority>, u64)> {
    let cert = auth.require_current_reader(app).await?;
    let entry = vault_join(app, auth.vault).await?;
    if entry
        .join
        .revocations
        .iter()
        .any(|rev| rev.device_id == auth.device || rev.device_id == author)
    {
        return Err(ErrorCode::Revoked.into());
    }
    let authority = app
        .authorities
        .get_or_fold(auth.vault, entry.version, entry.join, entry.anchor)
        .await?;
    if !authority.may_read(&cert) {
        return Err(ErrorCode::Forbidden.into());
    }
    if author != auth.device && app.store.device_blocked(auth.vault, author).await? {
        return Err(ErrorCode::Forbidden.into());
    }
    Ok((cert, authority, entry.version))
}
