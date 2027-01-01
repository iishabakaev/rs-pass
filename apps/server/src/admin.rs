//! Opt-in operator panel with metadata reads and vault controls.

use std::sync::atomic::Ordering;

use axum::Router;
use axum::extract::{FromRequestParts, Path, Query, Request, State};
use axum::http::request::Parts;
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::middleware::Next;
use axum::response::{Html, IntoResponse as _, Redirect, Response};
use axum::routing::{delete, get};
use rs_pass_model::VaultId;
use rs_pass_sync_proto::server::ErrorCode;
use secrecy::ExposeSecret as _;
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use subtle::ConstantTimeEq as _;

use crate::app::{App, now_ms};
use crate::reply::{ApiError, ApiResult};
use crate::store::Store;
use crate::store::admin::{AdminTotals, AdminVault};
use crate::{Config, Failure};

mod device_limit;
mod devices;
mod owner_changes;
mod quota;
mod registration;
mod storage_default;
mod vault_limit;

const PAGE_SIZE: usize = 100;

pub(crate) fn validate_config(config: &Config) -> anyhow::Result<()> {
    let Some(token) = &config.admin_token else {
        return Ok(());
    };
    let token = token.expose_secret();
    let reused = config
        .registration_token
        .as_ref()
        .is_some_and(|registration| registration.expose_secret() == token);
    if !valid_token(token) || reused {
        return Err(Failure::Configuration.into());
    }
    Ok(())
}

fn valid_token(token: &str) -> bool {
    (32..=256).contains(&token.len())
        && token
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-._~+/=".contains(&b))
}

pub(crate) fn static_routes(config: &Config) -> Router<App> {
    if config.admin_token.is_none() {
        return Router::new();
    }
    Router::new()
        .route("/admin", get(|| async { Redirect::temporary("admin/") }))
        .route(
            "/admin/",
            get(|| async { Html(include_str!("admin/index.html")) }),
        )
        .route(
            "/admin/admin.js",
            get(|| async {
                (
                    [(header::CONTENT_TYPE, "text/javascript; charset=utf-8")],
                    include_str!("admin/admin.js"),
                )
            }),
        )
        .route(
            "/admin/storage-default.js",
            get(|| async {
                (
                    [(header::CONTENT_TYPE, "text/javascript; charset=utf-8")],
                    include_str!("admin/storage-default.js"),
                )
            }),
        )
        .route(
            "/admin/device-limit.js",
            get(|| async {
                (
                    [(header::CONTENT_TYPE, "text/javascript; charset=utf-8")],
                    include_str!("admin/device-limit.js"),
                )
            }),
        )
        .route(
            "/admin/vault-limit.js",
            get(|| async {
                (
                    [(header::CONTENT_TYPE, "text/javascript; charset=utf-8")],
                    include_str!("admin/vault-limit.js"),
                )
            }),
        )
        .route(
            "/admin/registration.js",
            get(|| async {
                (
                    [(header::CONTENT_TYPE, "text/javascript; charset=utf-8")],
                    include_str!("admin/registration.js"),
                )
            }),
        )
        .route(
            "/admin/quotas.js",
            get(|| async {
                (
                    [(header::CONTENT_TYPE, "text/javascript; charset=utf-8")],
                    include_str!("admin/quotas.js"),
                )
            }),
        )
        .route(
            "/admin/vaults.js",
            get(|| async {
                (
                    [(header::CONTENT_TYPE, "text/javascript; charset=utf-8")],
                    include_str!("admin/vaults.js"),
                )
            }),
        )
        .route(
            "/admin/admin.css",
            get(|| async {
                (
                    [(header::CONTENT_TYPE, "text/css; charset=utf-8")],
                    include_str!("admin/admin.css"),
                )
            }),
        )
        .route(
            "/admin/devices.js",
            get(|| async {
                (
                    [(header::CONTENT_TYPE, "text/javascript; charset=utf-8")],
                    include_str!("admin/devices.js"),
                )
            }),
        )
        .route(
            "/admin/owner-changes.js",
            get(|| async {
                (
                    [(header::CONTENT_TYPE, "text/javascript; charset=utf-8")],
                    include_str!("admin/owner-changes.js"),
                )
            }),
        )
}

pub(crate) fn api_routes(config: &Config) -> Router<App> {
    if config.admin_token.is_none() {
        return Router::new();
    }
    Router::new()
        .route("/admin/api/overview", get(overview))
        .route(
            "/admin/api/storage-default",
            axum::routing::put(storage_default::set),
        )
        .route(
            "/admin/api/device-limit",
            axum::routing::put(device_limit::set),
        )
        .route(
            "/admin/api/vault-limit",
            axum::routing::put(vault_limit::set),
        )
        .route(
            "/admin/api/registration",
            axum::routing::put(registration::set),
        )
        .route(
            "/admin/api/vaults/{vault}/quota",
            axum::routing::put(quota::set),
        )
        .route("/admin/api/vaults/{vault}", delete(delete_vault))
        .route("/admin/api/vaults/{vault}/devices", get(devices::list))
        .route(
            "/admin/api/vaults/{vault}/devices/{device}/block",
            axum::routing::put(devices::set),
        )
        .route(
            "/admin/api/vaults/{vault}/devices/{device}/owner-change/{action}",
            axum::routing::put(owner_changes::apply),
        )
        .route(
            "/admin/api/vaults/{vault}/sessions",
            delete(revoke_sessions),
        )
}

/// Apply after error normalization so rejected requests also remain private.
pub(crate) async fn secure_headers(request: Request, next: Next) -> Response {
    let path = request.uri().path();
    let admin = path == "/admin" || path.starts_with("/admin/");
    let mut response = next.run(request).await;
    if admin {
        for (name, value) in [
            ("cache-control", "no-store"),
            ("referrer-policy", "no-referrer"),
            ("x-content-type-options", "nosniff"),
            ("cross-origin-resource-policy", "same-origin"),
            (
                "content-security-policy",
                "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; form-action 'none'; frame-ancestors 'none'; base-uri 'none'",
            ),
        ] {
            response
                .headers_mut()
                .insert(name, HeaderValue::from_static(value));
        }
    }
    response
}

struct Operator;

impl Operator {
    fn authenticate(headers: &HeaderMap, config: &Config) -> ApiResult<Self> {
        let expected = config
            .admin_token
            .as_ref()
            .ok_or(ApiError::new(ErrorCode::NotFound))?;
        let given = bearer(headers).ok_or(ApiError::new(ErrorCode::Unauthorized))?;
        if !bool::from(
            Sha256::digest(given.as_bytes())
                .ct_eq(&Sha256::digest(expected.expose_secret().as_bytes())),
        ) {
            return Err(ErrorCode::Unauthorized.into());
        }
        Ok(Self)
    }
}

impl FromRequestParts<App> for Operator {
    type Rejection = ApiError;

    fn from_request_parts(
        parts: &mut Parts,
        app: &App,
    ) -> impl Future<Output = Result<Self, Self::Rejection>> + Send {
        std::future::ready(Self::authenticate(&parts.headers, &app.config))
    }
}

fn bearer(headers: &HeaderMap) -> Option<&str> {
    let mut headers = headers.get_all(header::AUTHORIZATION).iter();
    let value = headers.next()?.to_str().ok()?;
    if headers.next().is_some() {
        return None;
    }
    let (scheme, token) = value.split_once(' ')?;
    (scheme.eq_ignore_ascii_case("Bearer") && !token.is_empty()).then_some(token)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Page {
    after: Option<String>,
}

#[derive(Serialize)]
struct Overview {
    version: &'static str,
    database: &'static str,
    limits: Limits,
    totals: AdminTotals,
    rate_limit: RateLimit,
    vaults: Vec<AdminVault>,
    next_after: Option<String>,
}

#[derive(Serialize)]
struct RateLimit {
    rejected_requests: u64,
    since_ms: u64,
}

#[derive(Serialize)]
struct Limits {
    vault_quota_bytes: u64,
    vault_quota_bytes_source: &'static str,
    max_devices_per_vault: u32,
    max_devices_per_vault_source: &'static str,
    max_vaults: u64,
    max_vaults_source: &'static str,
    rate_limit_per_second: u32,
    rate_limit_burst: u32,
    registration_required: bool,
    registration_source: &'static str,
}

async fn overview(
    State(app): State<App>,
    _operator: Operator,
    Query(page): Query<Page>,
) -> ApiResult<Response> {
    let after = page
        .after
        .as_deref()
        .map(str::parse::<VaultId>)
        .transpose()
        .map_err(|_| ApiError::new(ErrorCode::Invalid))?;
    let mut stored = app.store.admin_overview(after, now_ms()).await?;
    let registration = app.store.registration().await?;
    let vault_limit = app.store.vault_limit().await?;
    let device_limit = app.store.device_limit().await?;
    let storage_default = app.store.storage_default().await?;
    let has_more = stored.vaults.len() > PAGE_SIZE;
    stored.vaults.truncate(PAGE_SIZE);
    let next_after = has_more
        .then(|| stored.vaults.last().map(|vault| vault.id.to_string()))
        .flatten();
    let database = match app.store {
        Store::Sqlite(_) => "sqlite",
        #[cfg(feature = "postgres")]
        Store::Postgres(_) => "postgres",
    };
    let overview = Overview {
        version: env!("CARGO_PKG_VERSION"),
        database,
        limits: Limits {
            vault_quota_bytes: storage_default.unwrap_or(app.config.vault_quota_bytes),
            vault_quota_bytes_source: if storage_default.is_some() {
                "override"
            } else {
                "config"
            },
            max_devices_per_vault: device_limit.unwrap_or(app.config.max_devices_per_vault),
            max_devices_per_vault_source: if device_limit.is_some() {
                "override"
            } else {
                "config"
            },
            max_vaults: vault_limit.unwrap_or(app.config.max_vaults),
            max_vaults_source: if vault_limit.is_some() {
                "override"
            } else {
                "config"
            },
            rate_limit_per_second: app.config.rate_limit_per_second,
            rate_limit_burst: app.config.rate_limit_burst,
            registration_required: registration.hash(&app.config).is_some(),
            registration_source: registration.source(),
        },
        totals: stored.totals,
        rate_limit: RateLimit {
            rejected_requests: app.rate_limit_hits.load(Ordering::Relaxed),
            since_ms: app.started_ms,
        },
        vaults: stored.vaults,
        next_after,
    };
    let body = serde_json::to_vec(&overview).map_err(|_| ApiError::new(ErrorCode::Internal))?;
    Ok(([(header::CONTENT_TYPE, "application/json")], body).into_response())
}

async fn revoke_sessions(
    State(app): State<App>,
    _operator: Operator,
    Path(vault): Path<String>,
) -> ApiResult<StatusCode> {
    let vault = vault
        .parse::<VaultId>()
        .map_err(|_| ApiError::new(ErrorCode::Invalid))?;
    if !app.store.revoke_sessions(vault).await? {
        return Err(ErrorCode::NotFound.into());
    }
    Ok(StatusCode::NO_CONTENT)
}

async fn delete_vault(
    State(app): State<App>,
    _operator: Operator,
    Path(vault): Path<String>,
) -> ApiResult<StatusCode> {
    let vault = vault
        .parse::<VaultId>()
        .map_err(|_| ApiError::new(ErrorCode::Invalid))?;
    if !app.store.delete_vault(vault).await? {
        return Err(ErrorCode::NotFound.into());
    }
    // Recreated vaults restart join versions at 1, as in the owner deletion path.
    app.authorities.forget(vault);
    tracing::info!(%vault, "vault deleted by operator");
    Ok(StatusCode::NO_CONTENT)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn invalid_operator_tokens_fail_before_database_creation() -> anyhow::Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("must-not-exist.sqlite3");
        for token in [
            String::new(),
            "short".to_owned(),
            "x".repeat(257),
            format!("{} ", "x".repeat(32)),
            "пароль".repeat(10),
            "same-as-registration-0123456789abcdef".to_owned(),
        ] {
            let config = Config {
                database_url: path.display().to_string(),
                admin_token: Some(token.clone().into()),
                registration_token: Some("same-as-registration-0123456789abcdef".into()),
                ..Config::default()
            };
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
            let error = crate::serve_until(listener, config, std::future::ready(()))
                .await
                .unwrap_err();
            assert!(matches!(
                error.downcast_ref::<Failure>(),
                Some(Failure::Configuration)
            ));
            assert!(!path.exists());
            assert!(!error.to_string().contains(&token) || token.is_empty());
        }
        Ok(())
    }
}
