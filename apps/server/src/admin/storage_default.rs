//! Server-wide storage quota default control.

use axum::extract::{Request, State};
use axum::http::{StatusCode, header};
use rs_pass_sync_proto::server::ErrorCode;
use serde::Deserialize;

use super::Operator;
use crate::app::App;
use crate::reply::{ApiError, ApiResult, read_body};

#[derive(Deserialize)]
#[serde(untagged)]
enum Limit {
    Bytes(u64),
    Config(()),
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Change {
    vault_quota_bytes: Limit,
}

pub(super) async fn set(
    State(app): State<App>,
    _operator: Operator,
    request: Request,
) -> ApiResult<StatusCode> {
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
    let limit = match change.vault_quota_bytes {
        Limit::Bytes(bytes) if bytes <= 9_007_199_254_740_991 => Some(bytes),
        Limit::Config(()) => None,
        Limit::Bytes(_) => return Err(ErrorCode::Invalid.into()),
    };
    app.store.set_storage_default(limit).await?;
    Ok(StatusCode::NO_CONTENT)
}
