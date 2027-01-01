//! Routes, bearer auth and the request log (path template, status, latency, client label;
//! never values or tokens).

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Instant;

use axum::Router;
use axum::body::Body;
use axum::extract::{Extension, MatchedPath, Path, Request, State};
use axum::http::{HeaderValue, StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use serde::Serialize;

use super::cache::Cache;
use super::clients::{Client, Clients};
use crate::commands::get::field_value;
use crate::commands::service::resolve;

#[derive(Debug, Clone, Copy)]
pub(super) enum ApiError {
    NotFound,
    Unauthorized,
    Forbidden,
    /// No usable cache, including after access was refused during refresh.
    Unavailable,
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let (status, code) = match self {
            Self::NotFound => (StatusCode::NOT_FOUND, "not_found"),
            Self::Unauthorized => (StatusCode::UNAUTHORIZED, "unauthorized"),
            Self::Forbidden => (StatusCode::FORBIDDEN, "forbidden"),
            Self::Unavailable => (StatusCode::SERVICE_UNAVAILABLE, "unavailable"),
        };
        json(status, &serde_json::json!({ "error": code }))
    }
}

#[derive(Debug)]
struct App {
    cache: Arc<Cache>,
    clients: Clients,
}

pub(super) fn router(cache: Arc<Cache>, clients: Clients) -> Router {
    let app = Arc::new(App { cache, clients });
    Router::new()
        .route("/v1/secrets/{vault}/{item}/{field}", get(field))
        .route("/v1/secrets/{vault}/{item}", get(item))
        .route("/healthz", get(healthz))
        .route_layer(middleware::from_fn_with_state(Arc::clone(&app), guard))
        .fallback(|| async { ApiError::NotFound })
        .with_state(app)
}

/// Authenticates every route but `/healthz`, then logs the request.
async fn guard(
    State(app): State<Arc<App>>,
    matched: MatchedPath,
    mut request: Request,
    next: Next,
) -> Response {
    let start = Instant::now();
    let method = request.method().clone();
    let template = matched.as_str().to_owned();
    let mut label = "-".to_owned();
    let response = if template == "/healthz" {
        next.run(request).await
    } else if let Some(client) = app.clients.authenticate(request.headers()) {
        label.clone_from(&client.label);
        request.extensions_mut().insert(client);
        next.run(request).await
    } else {
        ApiError::Unauthorized.into_response()
    };
    eprintln!(
        "{method} {template} {} {}ms client={label}",
        response.status().as_u16(),
        start.elapsed().as_millis()
    );
    response
}

async fn healthz(State(app): State<Arc<App>>) -> StatusCode {
    if app.cache.ready() {
        StatusCode::OK
    } else {
        StatusCode::SERVICE_UNAVAILABLE
    }
}

async fn field(
    State(app): State<Arc<App>>,
    Extension(client): Extension<Arc<Client>>,
    Path((vault, item, field)): Path<(String, String, String)>,
) -> Result<Response, ApiError> {
    let value = read(&app, &client, &vault, move |cache| {
        let item = find_item(cache, &item)?;
        field_value(&item, &field).ok()
    })
    .await?;
    let value = secrecy::ExposeSecret::expose_secret(&value);
    Ok(json(StatusCode::OK, &Value { value }))
}

async fn item(
    State(app): State<Arc<App>>,
    Extension(client): Extension<Arc<Client>>,
    Path((vault, item)): Path<(String, String)>,
) -> Result<Response, ApiError> {
    let fields = read(&app, &client, &vault, move |cache| {
        find_item(cache, &item).map(|i| resolve::fields(&i))
    })
    .await?;
    let fields = fields
        .iter()
        .map(|(name, value)| (name.as_str(), value.as_str()))
        .collect();
    Ok(json(StatusCode::OK, &Fields { fields }))
}

/// Storage errors are logged (no values in them) and answered like a missing item.
fn find_item(vault: &rs_pass_vault::Vault, query: &str) -> Option<rs_pass_model::Item> {
    resolve::item(vault, query).unwrap_or_else(|e| {
        eprintln!("vault {}: read failed: {e:#}", vault.id());
        None
    })
}

/// Vault by id or prefix (404), allow-list (403), then `lookup` on it (404 on `None`).
async fn read<T: Send + 'static>(
    app: &App,
    client: &Client,
    vault: &str,
    lookup: impl FnOnce(&rs_pass_vault::Vault) -> Option<T> + Send + 'static,
) -> Result<T, ApiError> {
    let id = resolve::vault(&app.cache.ids(), vault).ok_or(ApiError::NotFound)?;
    if !client.allows(id) {
        return Err(ApiError::Forbidden);
    }
    app.cache.read(id, lookup).await
}

#[derive(Serialize)]
struct Value<'a> {
    value: &'a str,
}

#[derive(Serialize)]
struct Fields<'a> {
    fields: BTreeMap<&'a str, &'a str>,
}

fn json(status: StatusCode, body: &impl Serialize) -> Response {
    let bytes = serde_json::to_vec(body).unwrap_or_default();
    let mut response = (status, Body::from(bytes)).into_response();
    response.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json"),
    );
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}
