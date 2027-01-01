//! Router, shared state, rate limiting and request logging.

use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use axum::Router;
use axum::extract::{ConnectInfo, FromRequestParts, MatchedPath, Request, State};
use axum::http::request::Parts;
use axum::http::{HeaderMap, Method, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post};
use rs_pass_diagnostics::Code;
use rs_pass_model::VaultId;
use rs_pass_sync_proto::server::ErrorCode;
use tower_governor::GovernorError;
use tower_governor::governor::GovernorConfigBuilder;
use tower_governor::key_extractor::KeyExtractor;
use tracing::Instrument as _;

use crate::Config;
use crate::reply::{ApiError, ApiResult};
use crate::store::Store;

/// Shared by all handlers.
#[derive(Debug, Clone)]
pub(crate) struct App(Arc<Inner>);

#[derive(Debug)]
pub(crate) struct Inner {
    pub(crate) store: Store,
    pub(crate) config: Config,
    pub(crate) started_ms: u64,
    pub(crate) rate_limit_hits: AtomicU64,
    /// Last access audit retention run (Unix ms).
    pub(crate) audit_pruned_ms: AtomicU64,
    /// Folded membership per vault and join version: one fold per join change, not per
    /// login, push or audit check (`docs/tech/sharing.md` § Server ACL).
    pub(crate) authorities: crate::acl::AuthorityCache,
    pub(crate) policy: Option<Arc<dyn crate::relay_policy::AccessPolicy>>,
}

impl std::ops::Deref for App {
    type Target = Inner;

    fn deref(&self) -> &Inner {
        &self.0
    }
}

pub(crate) fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

/// Routes of `docs/tech/sync.md` § Server transport, plus the background task that prunes
/// the rate limiter (abort it when serving ends).
pub(crate) fn router(
    store: Store,
    config: Config,
    web_assets: Option<crate::web_vault::Assets>,
    policy: Option<Arc<dyn crate::relay_policy::AccessPolicy>>,
) -> (Router, Option<tokio::task::JoinHandle<()>>, App) {
    let app = App(Arc::new(Inner {
        store,
        config,
        started_ms: now_ms(),
        rate_limit_hits: AtomicU64::new(0),
        audit_pruned_ms: AtomicU64::new(0),
        authorities: crate::acl::AuthorityCache::default(),
        policy,
    }));
    let mut open = open_routes()
        .merge(crate::admin::api_routes(&app.config))
        .merge(crate::sharing::api_routes())
        .merge(crate::web_vault::api_routes(app.config.mode));
    if app.policy.is_some() {
        open = open.route(
            "/v1/vaults/{vault}/account-discovery",
            get(crate::relay_policy::probe).post(crate::relay_policy::discover),
        );
    }
    let (open, pruner) = rate_limited(open, &app);
    let router = Router::new()
        .route("/v1/health", get(health))
        .route("/v1/vaults/{vault}/heads", get(crate::log::heads))
        .route(
            "/v1/vaults/{vault}/retained-checkpoint",
            get(crate::log::retained_checkpoint),
        )
        .route(
            "/v1/vaults/{vault}/devices/{device}/prune",
            post(crate::log::prune),
        )
        .route(
            "/v1/vaults/{vault}/devices/{device}/seed",
            post(crate::log::seed_log),
        )
        .route("/v1/vaults/{vault}/usage", get(crate::usage::get))
        .route(
            "/v1/vaults/{vault}/devices/{device}/log",
            get(crate::log::pull).post(crate::log::push),
        )
        .route(
            "/v1/vaults/{vault}/devices/{device}/mirror",
            post(crate::log::mirror),
        )
        .route(
            "/v1/vaults/{vault}/devices/{device}/human-activity",
            get(crate::human_activity::read).post(crate::human_activity::publish),
        )
        .route("/v1/vaults/{vault}/audit", get(crate::audit::page))
        .route("/v1/vaults/{vault}", delete(crate::join::delete_vault))
        .merge(open)
        .merge(crate::admin::static_routes(&app.config))
        .merge(crate::sharing::static_routes(web_assets.clone()))
        .merge(crate::web_vault::static_routes(app.config.mode, web_assets))
        .fallback(|| async { ApiError::new(ErrorCode::NotFound) })
        .layer(middleware::from_fn(trace))
        .layer(middleware::from_fn(crate::admin::secure_headers))
        .layer(middleware::from_fn(crate::web_vault::secure_headers))
        .with_state(app.clone());
    (router, pruner, app)
}

/// Routes without a session.
fn open_routes() -> Router<App> {
    Router::new()
        .route(
            "/v1/vaults/{vault}/join",
            get(crate::join::get_join).put(crate::join::put_join),
        )
        .route(
            "/v1/vaults/{vault}/challenge",
            post(crate::session::challenge),
        )
        .route("/v1/vaults/{vault}/session", post(crate::session::session))
}

fn rate_limited(
    routes: Router<App>,
    app: &App,
) -> (Router<App>, Option<tokio::task::JoinHandle<()>>) {
    let config = &app.config;
    let per_second = config.rate_limit_per_second;
    if per_second == 0 {
        return (routes, None);
    }
    let Some(governor) = GovernorConfigBuilder::default()
        .per_nanosecond(1_000_000_000 / u64::from(per_second))
        .burst_size(config.rate_limit_burst.max(1))
        .key_extractor(ClientIp {
            trust_forwarded_for: config.trust_forwarded_for,
        })
        .finish()
    else {
        return (routes, None);
    };
    let limiter = Arc::clone(governor.limiter());
    let pruner = tokio::spawn(async move {
        let mut tick = tokio::time::interval(Duration::from_secs(60));
        loop {
            tick.tick().await;
            limiter.retain_recent();
        }
    });
    let app = app.clone();
    let layer = tower_governor::GovernorLayer::new(governor).error_handler(move |e| {
        match e {
            GovernorError::TooManyRequests { .. } => {
                let _ =
                    app.rate_limit_hits
                        .try_update(Ordering::Relaxed, Ordering::Relaxed, |hits| {
                            Some(hits.saturating_add(1))
                        });
                ApiError::new(ErrorCode::RateLimited)
            }
            _ => ApiError::new(ErrorCode::Internal),
        }
        .into_response()
    });
    (routes.layer(layer), Some(pruner))
}

/// Rate-limit key: TCP peer, or the last `X-Forwarded-For` entry behind a trusted proxy;
/// IPv6 by /64 ([`limit_key`]).
#[derive(Debug, Clone, Copy)]
struct ClientIp {
    trust_forwarded_for: bool,
}

impl KeyExtractor for ClientIp {
    type Key = IpAddr;

    fn extract<T>(&self, req: &axum::http::Request<T>) -> Result<IpAddr, GovernorError> {
        let peer = req
            .extensions()
            .get::<ConnectInfo<SocketAddr>>()
            .map(|c| c.0.ip());
        client_ip(self.trust_forwarded_for, req.headers(), peer)
            .map(limit_key)
            .ok_or(GovernorError::UnableToExtractKey)
    }
}

/// One bucket per IPv4 address or IPv6 /64: a single host usually holds a whole /64, so a
/// per-address key would give it 2^64 buckets. IPv4-mapped addresses count as IPv4.
fn limit_key(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V4(_) => ip,
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or_else(
            || IpAddr::V6(Ipv6Addr::from(u128::from(v6) & !u128::from(u64::MAX))),
            IpAddr::V4,
        ),
    }
}

fn client_ip(
    trust_forwarded_for: bool,
    headers: &HeaderMap,
    peer: Option<IpAddr>,
) -> Option<IpAddr> {
    let forwarded = trust_forwarded_for
        .then(|| headers.get_all("x-forwarded-for").iter().next_back())
        .flatten()
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.rsplit(',').next())
        .and_then(|ip| ip.trim().parse().ok());
    forwarded.or(peer)
}

/// Client IP as rate limiting sees it; `None` without a TCP peer.
#[derive(Debug, Clone, Copy)]
pub(crate) struct ClientAddr(pub(crate) Option<IpAddr>);

impl FromRequestParts<App> for ClientAddr {
    type Rejection = std::convert::Infallible;

    fn from_request_parts(
        parts: &mut Parts,
        app: &App,
    ) -> impl Future<Output = Result<Self, Self::Rejection>> + Send {
        let peer = parts
            .extensions
            .get::<ConnectInfo<SocketAddr>>()
            .map(|c| c.0.ip());
        let ip = client_ip(app.config.trust_forwarded_for, &parts.headers, peer);
        std::future::ready(Ok(Self(ip)))
    }
}

async fn health(State(app): State<App>) -> ApiResult<StatusCode> {
    app.store.ping().await?;
    Ok(StatusCode::OK)
}

/// One span per request: method, route template, vault id; status and latency at the end.
/// Never tokens, nonces, signatures or bodies.
async fn trace(method: Method, route: Option<MatchedPath>, req: Request, next: Next) -> Response {
    let route = route
        .as_ref()
        .map_or("unmatched", MatchedPath::as_str)
        .to_owned();
    let vault = path_vault(req.uri().path()).map(|v| v.to_string());
    let span = tracing::info_span!(
        "request",
        method = method_token(&method),
        route,
        vault = vault.as_deref().unwrap_or("-"),
    );
    let start = Instant::now();
    let response = crate::reply::normalize_failure(next.run(req).instrument(span.clone()).await);
    let latency_ms = u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX);
    trace_response(&response, &span, latency_ms);
    response
}

fn method_token(method: &Method) -> &'static str {
    match method.as_str() {
        "GET" => "GET",
        "HEAD" => "HEAD",
        "POST" => "POST",
        "PUT" => "PUT",
        "DELETE" => "DELETE",
        "CONNECT" => "CONNECT",
        "OPTIONS" => "OPTIONS",
        "TRACE" => "TRACE",
        "PATCH" => "PATCH",
        _ => "OTHER",
    }
}

fn trace_response(response: &Response, span: &tracing::Span, latency_ms: u64) {
    let status = response.status().as_u16();
    if let Some(code) = response.extensions().get::<Code>() {
        if response.status().is_server_error() {
            tracing::error!(parent: span, status, latency_ms, code = %code, "request failed");
        } else {
            tracing::warn!(parent: span, status, latency_ms, code = %code, "request failed");
        }
    } else {
        tracing::info!(parent: span, status, latency_ms, "request");
    }
}

/// Vault id of `/v1/vaults/{vault}/…`, only if it parses (no raw path bytes in logs).
fn path_vault(path: &str) -> Option<VaultId> {
    let rest = path.strip_prefix("/v1/vaults/")?;
    rest.split('/').next()?.parse().ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vault_from_path_only_when_valid() {
        let id = VaultId::new_random();
        assert_eq!(path_vault(&format!("/v1/vaults/{id}/heads")), Some(id));
        assert_eq!(path_vault("/v1/vaults/<script>/heads"), None);
        assert_eq!(path_vault("/v1/health"), None);
    }

    #[test]
    fn forwarded_for_only_when_trusted() -> anyhow::Result<()> {
        let peer: SocketAddr = "10.0.0.1:5000".parse()?;
        let req = axum::http::Request::builder()
            .header("x-forwarded-for", "1.1.1.1, 2.2.2.2")
            .extension(ConnectInfo(peer))
            .body(())?;
        let trusted = ClientIp {
            trust_forwarded_for: true,
        };
        let untrusted = ClientIp {
            trust_forwarded_for: false,
        };
        assert_eq!(trusted.extract(&req).ok(), Some("2.2.2.2".parse()?));
        assert_eq!(untrusted.extract(&req).ok(), Some(peer.ip()));
        Ok(())
    }

    #[test]
    fn ipv6_clients_share_a_bucket_per_64() -> anyhow::Result<()> {
        let key = |ip: &str| -> anyhow::Result<IpAddr> { Ok(limit_key(ip.parse()?)) };
        assert_eq!(key("2001:db8:1:2::1")?, key("2001:db8:1:2:ffff:1:2:3")?);
        assert_ne!(key("2001:db8:1:2::1")?, key("2001:db8:1:3::1")?);
        assert_eq!(key("::ffff:192.0.2.7")?, key("192.0.2.7")?);
        assert_ne!(key("::ffff:192.0.2.7")?, key("::ffff:192.0.2.8")?);
        let peer: SocketAddr = "[2001:db8::1]:5000".parse()?;
        let req = axum::http::Request::builder()
            .header("x-forwarded-for", "2001:db8:0:0:aaaa::9")
            .extension(ConnectInfo(peer))
            .body(())?;
        let trusted = ClientIp {
            trust_forwarded_for: true,
        };
        assert_eq!(trusted.extract(&req).ok(), Some("2001:db8::".parse()?));
        Ok(())
    }
}
