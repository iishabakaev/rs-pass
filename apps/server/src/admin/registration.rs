//! Operator policy changes never return a registration token.

use std::future::poll_fn;
use std::pin::Pin;

use axum::body::{Body, HttpBody as _};
use axum::extract::{Request, State};
use axum::http::{StatusCode, header};
use rs_pass_sync_proto::server::ErrorCode;
use secrecy::zeroize::Zeroize as _;
use secrecy::{ExposeSecret as _, ExposeSecretMut as _, SecretBox, SecretString};
use serde::{Deserialize, Deserializer};
use sha2::{Digest as _, Sha256};

use super::Operator;
use crate::app::App;
use crate::registration::Registration;
use crate::reply::{ApiError, ApiResult};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Change {
    mode: Mode,
    #[serde(default, deserialize_with = "token_field")]
    token: Option<SecretString>,
}

#[derive(Deserialize)]
#[serde(rename_all = "lowercase")]
enum Mode {
    Config,
    Open,
    Token,
}

fn token_field<'de, D: Deserializer<'de>>(d: D) -> Result<Option<SecretString>, D::Error> {
    SecretString::deserialize(d).map(Some)
}

async fn read_secret_body(mut body: Body) -> ApiResult<SecretBox<Vec<u8>>> {
    const LIMIT: usize = 1024;
    let mut bytes = SecretBox::new(Box::new(Vec::with_capacity(LIMIT)));
    while let Some(frame) = poll_fn(|cx| Pin::new(&mut body).poll_frame(cx)).await {
        let frame = frame.map_err(|_| ApiError::new(ErrorCode::TooLarge))?;
        let Ok(data) = frame.into_data() else {
            continue;
        };
        let too_large = data.len() > LIMIT - bytes.expose_secret().len();
        if !too_large {
            bytes.expose_secret_mut().extend_from_slice(&data);
        }
        // Shared chunks belong to the HTTP transport; wipe chunks we exclusively own.
        if let Ok(mut owned) = data.try_into_mut() {
            owned.as_mut().zeroize();
        }
        if too_large {
            return Err(ErrorCode::TooLarge.into());
        }
    }
    Ok(bytes)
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
    // Keep the application-owned parsing buffer and decoded token in zeroizing storage.
    let body = read_secret_body(request.into_body()).await?;
    let change: Change = serde_json::from_slice(body.expose_secret())
        .map_err(|_| ApiError::new(ErrorCode::Invalid))?;
    let policy = match (change.mode, change.token) {
        (Mode::Config, None) => Registration::Config,
        (Mode::Open, None) => Registration::Open,
        (Mode::Token, Some(token)) => {
            let token = token.expose_secret();
            if !super::valid_token(token) {
                return Err(ErrorCode::Invalid.into());
            }
            Registration::Token(Sha256::digest(token.as_bytes()).into())
        }
        _ => return Err(ErrorCode::Invalid.into()),
    };
    policy
        .validate_operator(&app.config)
        .map_err(|_| ApiError::new(ErrorCode::Invalid))?;
    app.store.set_registration(policy).await?;
    Ok(StatusCode::NO_CONTENT)
}
