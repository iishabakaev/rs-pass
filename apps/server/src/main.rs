//! `rs-pass-server`: run the sync server, or check a running one.

mod debug;
mod healthcheck;

use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Parser, Subcommand};
use rs_pass_server::{Config, Failure, LogFormat};
use tracing_subscriber::filter::filter_fn;
use tracing_subscriber::util::SubscriberInitExt as _;
use tracing_subscriber::{EnvFilter, Layer as _, layer::SubscriberExt as _};

#[derive(Debug, Parser)]
#[command(version, about)]
struct Cli {
    /// TOML configuration file; `RS_PASS_SERVER_*` variables override it.
    #[arg(long, env = "RS_PASS_SERVER_CONFIG")]
    config: Option<PathBuf>,
    #[command(subcommand)]
    command: Option<Command>,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Serve the API (default).
    Serve,
    /// Exit 0 if the local server answers `GET /v1/health`.
    Healthcheck,
    /// Collect local diagnostics for review; nothing is uploaded.
    Debug {
        #[command(subcommand)]
        command: debug::Command,
    },
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match run(cli) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            let failure = e
                .downcast_ref::<Failure>()
                .copied()
                .unwrap_or(Failure::Serve);
            // Configuration may have failed before a subscriber could be installed.
            init_logs(LogFormat::Json);
            tracing::error!(code = %failure.code(), "command failed");
            eprintln!("rs-pass-server: {failure} [{}]", failure.code());
            ExitCode::FAILURE
        }
    }
}

fn run(cli: Cli) -> anyhow::Result<()> {
    match cli.command.unwrap_or(Command::Serve) {
        Command::Debug { command } => debug::run(cli.config.as_deref(), command),
        Command::Healthcheck => {
            let config = Config::load(cli.config.as_deref())?;
            init_logs(config.log_format);
            healthcheck::run(&config)
        }
        Command::Serve => {
            let config = Config::load(cli.config.as_deref())?;
            init_logs(config.log_format);
            tokio::runtime::Runtime::new()
                .map_err(|_| Failure::Runtime)?
                .block_on(serve(config))
        }
    }
}

async fn serve(config: Config) -> anyhow::Result<()> {
    let listener = tokio::net::TcpListener::bind(config.listen)
        .await
        .map_err(|_| Failure::Listen)?;
    tracing::info!(
        tls = config.tls_cert.is_some(),
        registration_token = config.registration_token.is_some(),
        "rs-pass-server starting"
    );
    rs_pass_server::serve_until(listener, config, shutdown()).await?;
    tracing::info!("rs-pass-server stopped");
    Ok(())
}

/// Ctrl-C, or SIGTERM (container stop).
async fn shutdown() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };
    #[cfg(unix)]
    let term = async {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut s) => {
                s.recv().await;
            }
            Err(_) => std::future::pending().await,
        }
    };
    #[cfg(not(unix))]
    let term = std::future::pending::<()>();
    tokio::select! {
        () = ctrl_c => {},
        () = term => {},
    }
}

/// `RUST_LOG` filter, default `info`.
fn init_logs(format: LogFormat) {
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));
    // Dependencies can log addresses, request values and database details even at debug level.
    let targets = filter_fn(|metadata| {
        metadata.target() == "rs_pass_server" || metadata.target().starts_with("rs_pass_server::")
    });
    let layer = tracing_subscriber::fmt::layer()
        .with_ansi(false)
        .with_writer(std::io::stderr);
    let subscriber = tracing_subscriber::registry().with(filter);
    match format {
        LogFormat::Json => subscriber
            .with(
                layer
                    .json()
                    .with_current_span(true)
                    .with_span_list(false)
                    .with_filter(targets),
            )
            .try_init(),
        LogFormat::Pretty => subscriber
            .with(layer.pretty().with_filter(targets))
            .try_init(),
    }
    .ok();
}
