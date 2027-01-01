//! Register foreground stop notifications before readers or children can start.

#[cfg(unix)]
use tokio::signal::unix::{Signal, SignalKind, signal};
#[cfg(windows)]
use tokio::signal::windows::{CtrlBreak, CtrlC, ctrl_break, ctrl_c};

use anyhow::Context as _;

pub(super) struct Stop {
    #[cfg(unix)]
    term: Signal,
    #[cfg(unix)]
    interrupt: Signal,
    #[cfg(windows)]
    interrupt: CtrlC,
    #[cfg(windows)]
    control_break: CtrlBreak,
}

impl Stop {
    pub(super) fn new() -> anyhow::Result<Self> {
        #[cfg(unix)]
        return Ok(Self {
            term: signal(SignalKind::terminate()).context("agent cannot handle SIGTERM")?,
            interrupt: signal(SignalKind::interrupt()).context("agent cannot handle SIGINT")?,
        });
        #[cfg(windows)]
        Ok(Self {
            interrupt: ctrl_c().context("agent cannot handle Ctrl+C")?,
            control_break: ctrl_break().context("agent cannot handle Ctrl+Break")?,
        })
    }

    pub(super) async fn wait(&mut self) {
        #[cfg(unix)]
        tokio::select! {
            _ = self.term.recv() => {}
            _ = self.interrupt.recv() => {}
        }
        #[cfg(windows)]
        tokio::select! {
            _ = self.interrupt.recv() => {}
            _ = self.control_break.recv() => {}
        }
    }
}
