//! Server-wide device count quota control.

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
    Count(u32),
    Config(()),
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Change {
    max_devices_per_vault: Limit,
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
    let limit = match change.max_devices_per_vault {
        Limit::Count(count) => Some(count),
        Limit::Config(()) => None,
    };
    app.store.set_device_limit(limit).await?;
    Ok(StatusCode::NO_CONTENT)
}
