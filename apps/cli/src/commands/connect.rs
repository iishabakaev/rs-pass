//! `rs-pass connect`: serves a service account's vaults to cluster-internal clients
//! (`docs/tech/machine-secrets.md` § connect).

mod cache;
mod clients;
mod http;

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use anyhow::Context as _;
use clap::Args;

use super::service::TokenArgs;
use cache::Cache;
use clients::Clients;

#[derive(Debug, Args)]
pub(crate) struct ConnectArgs {
    #[command(flatten)]
    token: TokenArgs,
    /// Client tokens, one per line: `<token> [<vault id or prefix>,...]`; `#` comments.
    #[arg(long)]
    client_tokens: PathBuf,
    /// Listen address. Outside loopback, both TLS files are required.
    #[arg(long, default_value = "127.0.0.1:8181")]
    listen: SocketAddr,
    /// PEM certificate chain for HTTPS.
    #[arg(long, requires = "tls_key")]
    tls_cert: Option<PathBuf>,
    /// PEM private key for HTTPS.
    #[arg(long, requires = "tls_cert")]
    tls_key: Option<PathBuf>,
    /// Directory for the vault caches (useless without this process). Default: a new temp dir.
    #[arg(long)]
    state: Option<PathBuf>,
    /// Seconds between syncs.
    #[arg(long, default_value_t = 60, value_parser = clap::value_parser!(u64).range(1..))]
    refresh: u64,
}

pub(crate) fn run(args: &ConnectArgs) -> anyhow::Result<()> {
    let tls = match (&args.tls_cert, &args.tls_key) {
        (Some(cert), Some(key)) => {
            let server = rs_pass_tls::https_server(cert, key)?;
            Some(axum_server::tls_rustls::RustlsConfig::from_config(
                Arc::new(server),
            ))
        }
        (None, None) if args.listen.ip().is_loopback() => None,
        _ => anyhow::bail!("connect requires --tls-cert and --tls-key outside loopback"),
    };
    let account = args.token.account()?;
    let clients = Clients::load(&args.client_tokens, account.vaults())?;
    let temp = match &args.state {
        Some(_) => None,
        None => Some(
            tempfile::Builder::new()
                .prefix("rs-pass-connect-")
                .tempdir()
                .context("cannot create temp dir")?,
        ),
    };
    let state = args
        .state
        .clone()
        .or_else(|| temp.as_ref().map(|t| t.path().to_owned()))
        .context("no state directory")?;
    let cache = Arc::new(Cache::new(account.vaults()));
    let every = Duration::from_secs(args.refresh);
    let syncing = Arc::clone(&cache);
    std::thread::Builder::new()
        .name("sync".into())
        .spawn(move || cache::refresh(&syncing, &account, &state, every))
        .context("cannot start sync thread")?;
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .context("cannot start runtime")?;
    runtime.block_on(async {
        let listener = tokio::net::TcpListener::bind(args.listen)
            .await
            .with_context(|| format!("cannot listen on {}", args.listen))?;
        eprintln!("listening on {}", listener.local_addr()?);
        let router = http::router(cache, clients);
        if let Some(tls) = tls {
            axum_server::from_tcp_rustls(listener.into_std()?, tls)?
                .serve(router.into_make_service())
                .await?;
        } else {
            axum::serve(listener, router).await?;
        }
        anyhow::Ok(())
    })?;
    drop(temp);
    Ok(())
}
