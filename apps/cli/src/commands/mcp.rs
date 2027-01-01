//! `rs-pass mcp`: Model Context Protocol server on stdio for AI agents, backed by the unlocked
//! desktop app or an opted-in unlock session. Stdout is the MCP transport: nothing else may
//! print there.

pub(crate) mod desktop;
mod run;
pub(crate) mod tools;

use std::pin::Pin;
use std::task::{Context, Poll, ready};
use std::time::Duration;

use anyhow::Context as _;
use rmcp::ServiceExt as _;
use tokio::io::{AsyncRead, ReadBuf, Stdin};
use tokio::sync::watch;

use crate::session::NO_HOME;

#[derive(Debug, clap::Args)]
pub(crate) struct Args {
    /// Backend to use for authorized vault and browser operations.
    #[arg(long, value_enum, default_value = "desktop")]
    backend: BackendChoice,
}

#[derive(Clone, Copy, Debug, clap::ValueEnum)]
enum BackendChoice {
    Desktop,
    /// Local unlock session started with --mcp-policy (macOS and Linux).
    Session,
}

pub(crate) fn run(args: &Args) -> anyhow::Result<()> {
    let cwd = std::env::current_dir().context("no working directory")?;
    let backend = match args.backend {
        BackendChoice::Desktop => tools::Backend::Desktop(desktop::Desktop::new(
            rs_pass_vault::default_data_dir().context(NO_HOME)?,
        )),
        BackendChoice::Session => {
            anyhow::ensure!(cfg!(unix), "the MCP session backend needs macOS or Linux");
            tools::Backend::Session(crate::session::agent::default_socket().context(NO_HOME)?)
        }
    };
    let (eof, closed) = watch::channel(());
    let server = tools::Server::new(backend, cwd, closed);
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .context("cannot start runtime")?;
    let result = runtime.block_on(async {
        let (stdin, stdout) = rmcp::transport::stdio();
        let service = server
            .serve((Input { stdin, eof }, stdout))
            .await
            .context("MCP handshake failed")?;
        tokio::select! {
            ended = service.waiting() => {
                ended.context("MCP session failed")?;
            }
            () = stop_signal() => {}
        }
        anyhow::Ok(())
    });
    // A blocking desktop call can outlive its cancelled handler.
    runtime.shutdown_timeout(Duration::from_secs(1));
    result
}

// rmcp drains outstanding responses before cancelling handlers. Notify them at the read
// boundary instead, while they still own their process groups and outstanding approvals.
struct Input {
    stdin: Stdin,
    eof: watch::Sender<()>,
}

impl AsyncRead for Input {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let room = buf.remaining();
        let result = ready!(Pin::new(&mut self.stdin).poll_read(cx, buf));
        if result.is_err() || (room != 0 && buf.remaining() == room) {
            let _ = self.eof.send(());
        }
        Poll::Ready(result)
    }
}

/// SIGINT or SIGTERM (Unix); Ctrl-C elsewhere.
async fn stop_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        let (Ok(mut term), Ok(mut int)) = (
            signal(SignalKind::terminate()),
            signal(SignalKind::interrupt()),
        ) else {
            return std::future::pending().await;
        };
        tokio::select! {
            _ = term.recv() => {}
            _ = int.recv() => {}
        }
    }
    #[cfg(not(unix))]
    if tokio::signal::ctrl_c().await.is_err() {
        std::future::pending::<()>().await;
    }
}
