//! Fresh reference values delivered to one supervised foreground child.

use std::io::Write as _;
use std::process::ExitStatus;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context as _, bail};
use secrecy::{ExposeSecret as _, SecretString};
use tokio::process::{Child, Command};

use super::references::{bindings, values};
use super::stop::Stop;
use super::{AgentArgs, Binding};
use crate::commands::Usage;
use crate::commands::service::TOKEN_ENV;

pub(super) fn run(args: &AgentArgs) -> anyhow::Result<()> {
    let fields = Arc::new(bindings(&args.environment)?);
    validate(&args.command, &fields, cfg!(windows))?;
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .context("cannot start agent runtime")?;
    let result = runtime.block_on(watch(args, fields));
    runtime.shutdown_timeout(Duration::from_secs(1));
    match result? {
        Some(status) => crate::commands::secrets::exit_like(status),
        None => Ok(()),
    }
}

async fn watch(args: &AgentArgs, fields: Arc<Vec<Binding>>) -> anyhow::Result<Option<ExitStatus>> {
    let mut stop = Stop::new()?;
    let mut child = None;
    let result = cycles(args, fields, &mut stop, &mut child).await;
    if let Some(mut child) = child {
        terminate(&mut child).await?;
    }
    result
}

async fn cycles(
    args: &AgentArgs,
    fields: Arc<Vec<Binding>>,
    stop: &mut Stop,
    child: &mut Option<Child>,
) -> anyhow::Result<Option<ExitStatus>> {
    let mut previous: Vec<SecretString> = Vec::new();
    loop {
        let token = args.token.clone();
        let worker_fields = Arc::clone(&fields);
        let refresh = tokio::task::spawn_blocking(move || values(&token, &worker_fields));
        let fresh = tokio::select! {
            biased;
            () = stop.wait() => return Ok(None),
            status = wait(child) => return status.map(Some),
            result = refresh => result.map_err(|_| anyhow::anyhow!("agent refresh worker failed"))??,
        };
        if fresh
            .iter()
            .any(|value| value.expose_secret().contains('\0'))
        {
            bail!("agent environment values cannot contain NUL bytes");
        }
        let changed = previous.len() != fresh.len()
            || previous
                .iter()
                .zip(&fresh)
                .any(|(a, b)| a.expose_secret() != b.expose_secret());
        if changed {
            // A pending signal or natural exit wins over starting a replacement.
            tokio::select! {
                biased;
                () = stop.wait() => return Ok(None),
                status = wait(child) => return status.map(Some),
                () = std::future::ready(()) => {}
            }
            if !replace(args, &fields, &fresh, stop, child).await? {
                return Ok(None);
            }
            previous = fresh;
        } else {
            drop(fresh);
        }
        tokio::select! {
            biased;
            () = stop.wait() => return Ok(None),
            status = wait(child) => return status.map(Some),
            () = tokio::time::sleep(Duration::from_secs(args.refresh)) => {}
        }
    }
}

async fn replace(
    args: &AgentArgs,
    fields: &[Binding],
    values: &[SecretString],
    stop: &mut Stop,
    child: &mut Option<Child>,
) -> anyhow::Result<bool> {
    let initial = child.is_none();
    if let Some(mut old) = child.take() {
        terminate(&mut old).await?;
    }
    tokio::select! {
        biased;
        () = stop.wait() => return Ok(false),
        () = std::future::ready(()) => {}
    }
    *child = Some(start(args, fields, values)?);
    writeln!(
        std::io::stderr().lock(),
        "agent: {}",
        if initial { "ready" } else { "updated" }
    )?;
    Ok(true)
}

fn start(args: &AgentArgs, fields: &[Binding], values: &[SecretString]) -> anyhow::Result<Child> {
    let (program, arguments) = args
        .command
        .split_first()
        .context("agent needs a command")?;
    let mut command = Command::new(program);
    command
        .args(arguments)
        .env_remove(TOKEN_ENV)
        .kill_on_drop(true);
    for (field, value) in fields.iter().zip(values) {
        command.env(&field.name, value.expose_secret());
    }
    // Do not retain the process builder (and its OS-string secret copies) while awaiting.
    command
        .spawn()
        .map_err(|_| anyhow::anyhow!("agent cannot start command"))
}

async fn wait(child: &mut Option<Child>) -> anyhow::Result<ExitStatus> {
    let Some(running) = child.as_mut() else {
        return std::future::pending().await;
    };
    let status = running
        .wait()
        .await
        .context("agent cannot wait for command")?;
    // A reaped PID must never be signalled during cleanup.
    *child = None;
    Ok(status)
}

#[cfg(unix)]
async fn terminate(child: &mut Child) -> anyhow::Result<()> {
    // Check/reap before signalling. An unreaped child retains its PID until wait completes.
    if child
        .try_wait()
        .context("agent cannot inspect command")?
        .is_some()
    {
        return Ok(());
    }
    if let Some(pid) = child
        .id()
        .and_then(|pid| i32::try_from(pid).ok())
        .and_then(rustix::process::Pid::from_raw)
    {
        match rustix::process::kill_process(pid, rustix::process::Signal::TERM) {
            Ok(()) | Err(rustix::io::Errno::SRCH) => {}
            Err(_) => bail!("agent cannot terminate command"),
        }
    }
    if tokio::time::timeout(Duration::from_secs(1), child.wait())
        .await
        .is_err()
    {
        child.kill().await.context("agent cannot kill command")?;
    }
    child.wait().await.context("agent cannot reap command")?;
    Ok(())
}

#[cfg(windows)]
async fn terminate(child: &mut Child) -> anyhow::Result<()> {
    if child
        .try_wait()
        .context("agent cannot inspect command")?
        .is_some()
    {
        return Ok(());
    }
    // Windows has no direct-process SIGTERM equivalent. Kill waits for termination.
    child
        .kill()
        .await
        .context("agent cannot terminate command")?;
    child.wait().await.context("agent cannot reap command")?;
    Ok(())
}

fn validate(command: &[String], fields: &[Binding], windows: bool) -> anyhow::Result<()> {
    if fields.iter().any(|field| {
        if windows {
            field.name.eq_ignore_ascii_case(TOKEN_ENV)
        } else {
            field.name == TOKEN_ENV
        }
    }) {
        return Err(
            Usage("agent cannot bind its service token environment variable".into()).into(),
        );
    }
    if command.is_empty() || command.iter().any(|part| part.contains('\0')) {
        return Err(Usage("agent needs a command and arguments without NUL bytes".into()).into());
    }
    if windows {
        let program = command.first().context("agent needs a command")?;
        if !program.to_ascii_lowercase().ends_with(".exe") {
            return Err(Usage("Windows agent requires an explicit .exe executable".into()).into());
        }
        let mut names = std::collections::HashSet::new();
        if fields
            .iter()
            .any(|field| !names.insert(field.name.to_ascii_uppercase()))
        {
            return Err(Usage(
                "agent environment names must be unique without case on Windows".into(),
            )
            .into());
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests;
