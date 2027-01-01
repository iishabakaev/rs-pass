//! rs-pass sync server: untrusted relay for signed, encrypted device logs
//! (`docs/tech/sync.md` § Server transport).

mod acl;
mod admin;
mod app;
mod audit;
mod config;
mod diagnostics;
mod failure;
mod human_activity;
mod join;
mod log;
mod registration;
pub mod relay_policy;
mod reply;
mod session;
mod sharing;
mod store;
mod usage;
mod web_vault;

use std::future::Future;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use axum_server::tls_rustls::RustlsConfig;

pub use config::{Config, ENV_PREFIX, LogFormat, ServerMode};
pub use diagnostics::diagnostic_report;
pub use failure::Failure;

fn listener_tls(config: &Config, bound: SocketAddr) -> Result<Option<RustlsConfig>, Failure> {
    match (&config.tls_cert, &config.tls_key) {
        (Some(cert), Some(key)) => {
            let server = rs_pass_tls::https_server(cert, key).map_err(|_| Failure::Tls)?;
            Ok(Some(RustlsConfig::from_config(Arc::new(server))))
        }
        (None, None) if bound.ip().is_loopback() || config.allow_proxy_http => Ok(None),
        _ => Err(Failure::TlsConfiguration),
    }
}

/// Serve the API on `listener` until the process ends.
///
/// # Errors
/// Database open/migration failure, unreadable TLS or browser assets, or a fatal listener error.
pub async fn serve(listener: tokio::net::TcpListener, config: Config) -> anyhow::Result<()> {
    serve_until(listener, config, std::future::pending()).await
}

/// [`serve`] until `shutdown` completes, then finish open requests (at most 10 s with TLS).
///
/// # Errors
/// As [`serve`].
pub async fn serve_until(
    listener: tokio::net::TcpListener,
    config: Config,
    shutdown: impl Future<Output = ()> + Send + 'static,
) -> anyhow::Result<()> {
    admin::validate_config(&config)?;
    let address = listener.local_addr().map_err(|_| Failure::Listen)?;
    let tls = listener_tls(&config, address)?;
    let web_assets = web_vault::Assets::load(&config)?;
    let store = store::Store::open(&config.database_url)
        .await
        .map_err(|_| Failure::Database)?;
    store
        .registration()
        .await
        .map_err(|_| Failure::Database)?
        .validate_operator(&config)?;
    let (router, pruner, _) = app::router(store, config, web_assets, None);
    let make = router.into_make_service_with_connect_info::<SocketAddr>();
    let result = match tls {
        None => {
            axum::serve(listener, make)
                .with_graceful_shutdown(shutdown)
                .await
        }
        Some(tls) => {
            let handle = axum_server::Handle::new();
            let stop = handle.clone();
            tokio::spawn(async move {
                shutdown.await;
                stop.graceful_shutdown(Some(Duration::from_secs(10)));
            });
            let listener = listener.into_std().map_err(|_| Failure::Serve)?;
            axum_server::from_tcp_rustls(listener, tls)
                .map_err(|_| Failure::Serve)?
                .handle(handle)
                .serve(make)
                .await
        }
    };
    if let Some(pruner) = pruner {
        pruner.abort();
    }
    result.map_err(|_| Failure::Serve.into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plaintext_requires_bound_loopback_or_explicit_proxy() {
        let mut config = Config::default();
        let wildcard = SocketAddr::from(([0, 0, 0, 0], 8080));
        // Embedders can pass a different listener even if config.listen is loopback.
        assert!(matches!(
            listener_tls(&config, wildcard),
            Err(Failure::TlsConfiguration)
        ));
        config.allow_proxy_http = true;
        assert!(matches!(listener_tls(&config, wildcard), Ok(None)));
        config.tls_cert = Some("test-certificate.pem".into());
        assert!(matches!(
            listener_tls(&config, wildcard),
            Err(Failure::TlsConfiguration)
        ));
    }
}
