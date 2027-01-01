//! Metadata-only device listing and reversible relay access restrictions.

use axum::extract::{Path, Query, Request, State};
use axum::http::{StatusCode, header};
use axum::response::{IntoResponse as _, Response};
use rs_pass_model::{DeviceId, VaultId};
use rs_pass_sync_proto::DeviceCert;
use rs_pass_sync_proto::membership::Role;
use rs_pass_sync_proto::server::ErrorCode;
use serde::{Deserialize, Serialize};

use super::{Operator, PAGE_SIZE};
use crate::acl::VaultAuthority;
use crate::app::App;
use crate::reply::{ApiError, ApiResult, read_body};
use crate::session::{VaultJoin, vault_join};
use crate::store::admin::AdminDevice;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Page {
    after: Option<String>,
}

#[derive(Serialize)]
struct Devices {
    devices: Vec<Device>,
    next_after: Option<String>,
}

#[derive(Serialize)]
struct Device {
    #[serde(flatten)]
    stored: AdminDevice,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    revoked: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    service: Option<Service>,
}

#[derive(Serialize)]
struct Service {
    member: String,
    label: Option<String>,
    role: &'static str,
    removed: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Change {
    blocked: bool,
}

pub(super) async fn list(
    State(app): State<App>,
    _operator: Operator,
    Path(vault): Path<String>,
    Query(page): Query<Page>,
) -> ApiResult<Response> {
    let vault = vault
        .parse::<VaultId>()
        .map_err(|_| ApiError::new(ErrorCode::Invalid))?;
    let after = page
        .after
        .as_deref()
        .map(str::parse::<DeviceId>)
        .transpose()
        .map_err(|_| ApiError::new(ErrorCode::Invalid))?;
    let mut devices = app
        .store
        .admin_devices(vault, after)
        .await?
        .ok_or(ApiError::new(ErrorCode::NotFound))?;
    let has_more = devices.len() > PAGE_SIZE;
    devices.truncate(PAGE_SIZE);
    let next_after = has_more
        .then(|| devices.last().map(|device| device.id.to_string()))
        .flatten();
    let VaultJoin {
        join,
        version,
        anchor,
    } = vault_join(&app, vault).await?;
    let revoked: std::collections::HashSet<_> =
        join.revocations.iter().map(|r| r.device_id).collect();
    let authority = app
        .authorities
        .get_or_fold(vault, version, join, anchor)
        .await?;
    let devices = devices
        .into_iter()
        .map(|stored| Device {
            revoked: revoked.contains(&stored.id),
            service: service(&authority, &stored),
            stored,
        })
        .collect();
    let body = serde_json::to_vec(&Devices {
        devices,
        next_after,
    })
    .map_err(|_| ApiError::new(ErrorCode::Internal))?;
    Ok(([(header::CONTENT_TYPE, "application/json")], body).into_response())
}

fn service(authority: &VaultAuthority, stored: &AdminDevice) -> Option<Service> {
    let VaultAuthority::Roster(roster) = authority else {
        return None;
    };
    let cert = DeviceCert::from_cbor(&stored.cert).ok()?;
    let id = cert.user_id?;
    if cert.platform.as_deref() != Some("service")
        || cert.device_id != stored.id
        || id == roster.genesis_user
    {
        return None;
    }
    let member = roster.member(&id)?;
    cert.verify(member.key.public.signing()).ok()?;
    Some(Service {
        member: VaultId::from_bytes(id).to_string(),
        label: cert.name,
        role: match member.role {
            Role::Owner => "owner",
            Role::Editor => "editor",
            Role::Viewer => "viewer",
        },
        removed: member.removed,
    })
}

pub(super) async fn set(
    State(app): State<App>,
    _operator: Operator,
    Path((vault, device)): Path<(String, String)>,
    request: Request,
) -> ApiResult<StatusCode> {
    let vault = vault
        .parse::<VaultId>()
        .map_err(|_| ApiError::new(ErrorCode::Invalid))?;
    let device = device
        .parse::<DeviceId>()
        .map_err(|_| ApiError::new(ErrorCode::Invalid))?;
    if request
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .is_none_or(|value| value.split(';').next().unwrap_or("").trim() != "application/json")
    {
        return Err(ErrorCode::Invalid.into());
    }
    let body = read_body(request.into_body(), 1024).await?;
    let change: Change =
        serde_json::from_slice(&body).map_err(|_| ApiError::new(ErrorCode::Invalid))?;
    if !app
        .store
        .set_device_blocked(vault, device, change.blocked)
        .await?
    {
        return Err(ErrorCode::NotFound.into());
    }
    Ok(StatusCode::NO_CONTENT)
}
