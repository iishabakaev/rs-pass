use std::collections::BTreeMap;
use std::io::Write as _;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use anyhow::Context as _;
use secrecy::ExposeSecret as _;
use zeroize::Zeroizing;

use super::references::{account, bindings, values};
use super::stop::Stop;
use super::{AgentArgs, Binding, MAX_BYTES};
use crate::commands::service::TokenArgs;

mod file;
mod template;
#[cfg(unix)]
mod unix;
#[cfg(windows)]
mod windows;
#[cfg(unix)]
use unix::Output;
#[cfg(windows)]
use windows::Output;

const OUTPUT: &str = "secrets.json";

pub(super) fn run(args: &AgentArgs) -> anyhow::Result<()> {
    let source = Arc::new(file::Source::new(args)?);
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .context("cannot start agent runtime")?;
    let result = runtime.block_on(watch(args, source));
    // A cancelled worker can finish a network read, but never owns or writes the output.
    runtime.shutdown_timeout(Duration::from_secs(1));
    result
}

async fn watch(args: &AgentArgs, source: Arc<file::Source>) -> anyhow::Result<()> {
    let mut stop = Stop::new()?;
    let output = Output::create(
        args.output_dir
            .as_deref()
            .context("agent output directory is required")?,
        source.output_name(),
    )?;
    let result = watch_cycles(args, source, &output, &mut stop).await;
    // Explicit cleanup reports failure even on a normal stop; Drop retries after an error.
    output.close()?;
    result
}

async fn watch_cycles(
    args: &AgentArgs,
    source: Arc<file::Source>,
    output: &Output,
    stop: &mut Stop,
) -> anyhow::Result<()> {
    let mut ready = false;
    loop {
        let token = args.token.clone();
        let source = Arc::clone(&source);
        let refresh = tokio::task::spawn_blocking(move || source.render(&token));
        let bytes = tokio::select! {
            biased;
            () = stop.wait() => return Ok(()),
            result = refresh => result.map_err(|_| anyhow::anyhow!("agent refresh worker failed"))??,
        };
        // Check queued signals again after the pull, before publication.
        tokio::select! {
            biased;
            () = stop.wait() => return Ok(()),
            () = std::future::ready(()) => {}
        }
        let changed = output.publish(&bytes)?;
        if !ready {
            writeln!(std::io::stderr().lock(), "agent: ready")?;
            ready = true;
        } else if changed {
            writeln!(std::io::stderr().lock(), "agent: updated")?;
        }
        drop(bytes);
        tokio::select! {
            biased;
            () = stop.wait() => return Ok(()),
            () = tokio::time::sleep(Duration::from_secs(args.refresh)) => {}
        }
    }
}

fn render(token: &TokenArgs, fields: &[Binding]) -> anyhow::Result<Zeroizing<Vec<u8>>> {
    let values = values(token, fields)?;
    let properties: BTreeMap<&str, &str> = fields
        .iter()
        .zip(&values)
        .map(|(field, value)| (field.name.as_str(), value.expose_secret()))
        .collect();
    let mut json = JsonBuffer(Zeroizing::new(Vec::with_capacity(MAX_BYTES)));
    serde_json::to_writer(&mut json, &properties)
        .map_err(|_| anyhow::anyhow!("agent JSON exceeds 16 MiB or cannot be encoded"))?;
    Ok(json.0)
}

struct JsonBuffer(Zeroizing<Vec<u8>>);

impl std::io::Write for JsonBuffer {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        if bytes.len() > MAX_BYTES.saturating_sub(self.0.len()) {
            return Err(std::io::ErrorKind::FileTooLarge.into());
        }
        self.0.extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

pub(super) fn read_regular(path: &Path, limit: usize) -> anyhow::Result<Zeroizing<Vec<u8>>> {
    #[cfg(unix)]
    return unix::read_regular(path, limit, false);
    #[cfg(windows)]
    windows::read_regular(path, limit)
}

#[cfg(all(test, unix))]
mod tests;
