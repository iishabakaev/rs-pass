//! Keep the parent alive until the direct child and its plaintext are gone.

use std::path::Path;
use std::process::ExitStatus;
use std::sync::atomic::{AtomicBool, Ordering};

use anyhow::Context as _;
use tokio::process::Command;

#[cfg(unix)]
mod signals;

static CANCELLED: AtomicBool = AtomicBool::new(false);

pub(super) struct Foreground {
    runtime: tokio::runtime::Runtime,
    cancelled: &'static AtomicBool,
    #[cfg(unix)]
    _handlers: [signals::Handler; 2],
}

impl Foreground {
    pub(super) fn new() -> anyhow::Result<Self> {
        Ok(Self {
            runtime: tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()?,
            cancelled: &CANCELLED,
            #[cfg(unix)]
            _handlers: [
                signals::Handler::install(nix::libc::SIGINT)?,
                signals::Handler::install(nix::libc::SIGTERM)?,
            ],
        })
    }

    pub(super) fn check(&self) -> anyhow::Result<()> {
        anyhow::ensure!(!self.cancelled.load(Ordering::SeqCst), "command cancelled");
        Ok(())
    }

    #[cfg(unix)]
    async fn wait_for_cancel(&self) {
        while !self.cancelled.load(Ordering::SeqCst) {
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
    }

    pub(super) fn run<T>(
        &self,
        file: &Path,
        plain: &[u8],
        program: &str,
        configure: impl FnOnce(&mut Command, &Path),
        finish: impl FnOnce(ExitStatus, &Path) -> anyhow::Result<T>,
    ) -> anyhow::Result<T> {
        self.runtime.block_on(async {
            let (dir, path) = super::private_temp(file, plain)?;
            let result = async {
                let mut cmd = Command::new(program);
                configure(&mut cmd, &path);
                self.check()?;
                let mut child = cmd
                    .kill_on_drop(true)
                    .spawn()
                    .with_context(|| format!("cannot run {program}"))?;
                #[cfg(unix)]
                let status = tokio::select! {
                    biased;
                    () = self.wait_for_cancel() => None,
                    status = child.wait() => Some(status?),
                };
                #[cfg(unix)]
                let Some(status) = status else {
                    child.kill().await.context("cannot stop child")?;
                    anyhow::bail!("command cancelled");
                };
                #[cfg(not(unix))]
                let status = child.wait().await?;
                self.check()?;
                finish(status, &path)
            }
            .await;
            dir.close()
                .context("cannot remove private temporary directory")?;
            result
        })
    }
}
