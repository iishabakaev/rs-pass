//! Persistent per-vault storage quota controls.

use axum::extract::{Path, Request, State};
use axum::http::{StatusCode, header};
use rs_pass_model::VaultId;
use rs_pass_sync_proto::server::ErrorCode;
use serde::Deserialize;

use super::Operator;
use crate::app::App;
use crate::reply::{ApiError, ApiResult, read_body};

#[derive(Deserialize)]
#[serde(untagged)]
enum Quota {
    Bytes(u64),
    Default(()),
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Change {
    quota_bytes: Quota,
}

pub(super) async fn set(
    State(app): State<App>,
    _operator: Operator,
    Path(vault): Path<String>,
    request: Request,
) -> ApiResult<StatusCode> {
    let vault = vault
        .parse::<VaultId>()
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
    let bytes = match change.quota_bytes {
        Quota::Bytes(bytes) if bytes <= 9_007_199_254_740_991 => Some(bytes),
        Quota::Default(()) => None,
        Quota::Bytes(_) => return Err(ErrorCode::Invalid.into()),
    };
    if !app.store.set_quota(vault, bytes).await? {
        return Err(ErrorCode::NotFound.into());
    }
    Ok(StatusCode::NO_CONTENT)
}
