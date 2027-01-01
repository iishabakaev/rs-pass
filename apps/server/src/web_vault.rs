//! Read-only browser access to the relay's encrypted vault data.

mod session;

use std::path::Path;

use axum::Router;
use axum::body::Bytes;
use axum::extract::{Path as RoutePath, RawQuery, Request, State};
use axum::http::{HeaderValue, StatusCode, header};
use axum::middleware::Next;
use axum::response::{Html, Redirect, Response};
use axum::routing::{get, post};
use rs_pass_sync_proto::server::{ErrorCode, Heads, LogChunk};

use crate::app::{App, ClientAddr};
use crate::audit::LogFetch;
use crate::join::vault_id;
use crate::reply::{ApiError, ApiResult, Cbor, cbor_bytes};
use crate::{Config, Failure, ServerMode};

#[derive(Clone)]
pub(crate) struct Assets {
    pub(crate) js: Bytes,
    pub(crate) wasm: Bytes,
}

impl Assets {
    pub(crate) fn load(config: &Config) -> Result<Option<Self>, Failure> {
        let Some(dir) = config.web_vault_assets.as_deref() else {
            return if config.mode == ServerMode::Relay {
                Ok(None)
            } else {
                Err(Failure::Configuration)
            };
        };
        let js = read(dir, "web_vault.js")?;
        let wasm = read(dir, "web_vault_bg.wasm")?;
        if !wasm.starts_with(b"\0asm\x01\0\0\0") {
            return Err(Failure::Configuration);
        }
        Ok(Some(Self { js, wasm }))
    }
}

fn read(dir: &Path, name: &str) -> Result<Bytes, Failure> {
    let bytes = std::fs::read(dir.join(name)).map_err(|_| Failure::Configuration)?;
    if bytes.is_empty() {
        return Err(Failure::Configuration);
    }
    Ok(bytes.into())
}

pub(crate) fn api_routes(mode: ServerMode) -> Router<App> {
    if mode == ServerMode::Relay {
        return Router::new();
    }
    Router::new()
        .route("/vault/api/{vault}/join", get(crate::join::get_join))
        .route("/vault/api/{vault}/challenge", post(session::challenge))
        .route("/vault/api/{vault}/session", post(session::login))
}

pub(crate) fn static_routes(mode: ServerMode, assets: Option<Assets>) -> Router<App> {
    if mode == ServerMode::Relay {
        return Router::new();
    }
    let Some(Assets { js, wasm }) = assets else {
        return Router::new();
    };
    let script = "text/javascript; charset=utf-8";
    Router::new()
        .route("/vault", get(|| async { Redirect::temporary("vault/") }))
        .route(
            "/vault/",
            get(|| async { Html(include_str!("web_vault/index.html")) }),
        )
        .route(
            "/vault/page.js",
            get(move || async move {
                (
                    [(header::CONTENT_TYPE, script)],
                    include_str!("web_vault/page.js"),
                )
            }),
        )
        .route(
            "/vault/worker.js",
            get(move || async move {
                (
                    [(header::CONTENT_TYPE, script)],
                    include_str!("web_vault/worker.js"),
                )
            }),
        )
        .route(
            "/vault/style.css",
            get(|| async {
                (
                    [(header::CONTENT_TYPE, "text/css; charset=utf-8")],
                    include_str!("web_vault/style.css"),
                )
            }),
        )
        .route(
            "/vault/web_vault.js",
            get(move || async move { ([(header::CONTENT_TYPE, script)], js) }),
        )
        .route(
            "/vault/web_vault_bg.wasm",
            get(move || async move { ([(header::CONTENT_TYPE, "application/wasm")], wasm) }),
        )
        .route("/vault/api/{vault}/heads", get(heads))
        .route(
            "/vault/api/{vault}/retained-checkpoint",
            get(retained_checkpoint),
        )
        .route("/vault/api/{vault}/log/{device}", get(log))
}

pub(crate) async fn secure_headers(request: Request, next: Next) -> Response {
    let path = request.uri().path();
    let web = path == "/vault" || path.starts_with("/vault/");
    let mut response = next.run(request).await;
    if web {
        for (name, value) in [
            ("cache-control", "no-store"),
            ("referrer-policy", "no-referrer"),
            ("x-content-type-options", "nosniff"),
            ("cross-origin-resource-policy", "same-origin"),
            (
                "content-security-policy",
                "default-src 'none'; script-src 'self' 'wasm-unsafe-eval'; worker-src 'self'; style-src 'self'; connect-src 'self'; form-action 'none'; frame-ancestors 'none'; base-uri 'none'",
            ),
        ] {
            response
                .headers_mut()
                .insert(name, HeaderValue::from_static(value));
        }
    }
    response
}

async fn heads(
    State(app): State<App>,
    auth: session::Reader,
    RoutePath(vault): RoutePath<String>,
) -> ApiResult<Cbor<Heads>> {
    let vault = vault_id(&vault)?;
    auth.require(&app, vault).await?;
    Ok(Cbor(app.store.heads(vault).await?))
}

async fn log(
    State(app): State<App>,
    auth: session::Reader,
    ClientAddr(ip): ClientAddr,
    RoutePath((vault, device)): RoutePath<(String, String)>,
    RawQuery(query): RawQuery,
) -> ApiResult<Cbor<LogChunk>> {
    let vault = vault_id(&vault)?;
    let (reader, user) = auth.require(&app, vault).await?;
    let device = device
        .parse()
        .map_err(|_| ApiError::new(ErrorCode::NotFound))?;
    let after = crate::log::query_u64(query.as_deref(), "after")?.unwrap_or(0);
    let chunk = app
        .store
        .read_chunk(vault, device, after, app.config.max_chunk_bytes)
        .await?
        .ok_or(ApiError::new(ErrorCode::NotFound))?;
    let chunk = crate::audit::record(
        &app,
        LogFetch {
            auth: crate::session::Auth {
                vault,
                device: reader,
                owner: None,
            },
            reader_user: Some(user),
            ip,
            log_device: device,
            after,
        },
        chunk,
    )
    .await?;
    Ok(Cbor(LogChunk {
        head: chunk.head,
        first: chunk.first,
        frames: chunk.frames,
        base: chunk.base,
    }))
}

async fn retained_checkpoint(
    State(app): State<App>,
    auth: session::Reader,
    RoutePath(vault): RoutePath<String>,
) -> ApiResult<Response> {
    let vault = vault_id(&vault)?;
    auth.require(&app, vault).await?;
    let bytes = app
        .store
        .retained_checkpoint(vault)
        .await?
        .ok_or(ApiError::new(ErrorCode::NotFound))?;
    Ok(cbor_bytes(StatusCode::OK, bytes))
}
