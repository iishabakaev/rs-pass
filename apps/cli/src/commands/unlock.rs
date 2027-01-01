//! `rs-pass unlock` / `lock`: unlock session (`docs/product/cli.md` § Unlock session).

use std::path::PathBuf;
use std::time::{Duration, Instant};

use anyhow::Context as _;
use clap::Args;

use crate::session::{Context, NO_HOME, agent};

#[derive(Debug, Args)]
pub(crate) struct UnlockArgs {
    /// End the session after this long without use (`15m`, `1h`, `PT0.5S`, or minutes; `0` = never).
    /// Default: the `auto-lock` setting of the vault.
    #[arg(long, value_parser = parse_timeout)]
    timeout: Option<Duration>,
    /// Load an explicit per-item and per-command MCP policy for this unlock session.
    #[arg(long, value_name = "PATH")]
    mcp_policy: Option<PathBuf>,
}

/// Hidden: the agent process `unlock` starts.
#[derive(Debug, Args)]
pub(crate) struct AgentArgs {
    #[arg(long)]
    socket: PathBuf,
    /// Whole seconds of the idle timeout.
    #[arg(long)]
    idle_secs: u64,
    /// Fractional part of the idle timeout.
    #[arg(long, default_value_t = 0, value_parser = clap::value_parser!(u32).range(..1_000_000_000))]
    idle_subsec_nanos: u32,
}

fn parse_timeout(text: &str) -> Result<Duration, String> {
    let timeout = if let Ok(minutes) = text.parse::<u64>() {
        minutes
            .checked_mul(60)
            .map(Duration::from_secs)
            .ok_or_else(|| "timeout too long".to_owned())?
    } else {
        let duration: jiff::SignedDuration = text
            .parse()
            .map_err(|e| format!("{e}; examples: 15m, 1h, 0"))?;
        Duration::try_from(duration).map_err(|_| "negative timeout".to_owned())?
    };
    // Jiff truncates fractional microseconds below 1 ns to zero (no deadline).
    if timeout.is_zero() && text.bytes().any(|b| matches!(b, b'1'..=b'9')) {
        return Err("timeout shorter than one nanosecond".to_owned());
    }
    if Instant::now().checked_add(timeout).is_none() {
        return Err("timeout too long".to_owned());
    }
    Ok(timeout)
}

pub(crate) fn unlock(ctx: &mut Context, args: &UnlockArgs) -> anyhow::Result<()> {
    if cfg!(not(unix)) {
        anyhow::bail!("unlock sessions need macOS or Linux");
    }
    let socket = agent::default_socket().context(NO_HOME)?;
    let (vault, kek, secret_key) = ctx.unlock_account_fresh()?;
    #[cfg(unix)]
    let policy = args
        .mcp_policy
        .as_ref()
        .map(|path| crate::session::mcp::SessionPolicy::load(path, ctx, &vault))
        .transpose()?;
    #[cfg(not(unix))]
    let _ = &args.mcp_policy;
    let idle = match args.timeout {
        Some(timeout) => timeout,
        None => Duration::from_secs(u64::from(vault.settings()?.auto_lock_minutes) * 60),
    };
    // Release the vault file before starting an agent that can open it for MCP.
    drop(vault);
    // One session per data dir: a new unlock replaces the old one.
    agent::lock(&socket);
    #[cfg(unix)]
    spawn(&socket, idle, &kek, &secret_key, policy.as_ref())?;
    #[cfg(not(unix))]
    spawn(&socket, idle, &kek, &secret_key)?;
    let ends = if idle.is_zero() {
        String::from("`rs-pass lock` ends it")
    } else {
        let interval = if idle.subsec_nanos() == 0 && idle.as_secs().is_multiple_of(60) {
            format!("{} min", idle.as_secs() / 60)
        } else {
            format!("{idle:?}")
        };
        format!("ends after {interval} unused or `rs-pass lock`")
    };
    eprintln!("unlocked for this user's rs-pass commands; {ends}");
    Ok(())
}

pub(crate) fn lock() {
    if agent::lock_all() {
        eprintln!("locked");
    } else {
        eprintln!("no unlock session");
    }
}

#[cfg(unix)]
pub(crate) fn agent(args: &AgentArgs) -> anyhow::Result<()> {
    crate::session::serve::run(&args.socket, args.idle_timeout())
}

#[cfg(unix)]
impl AgentArgs {
    fn idle_timeout(&self) -> Option<Duration> {
        let idle = Duration::new(self.idle_secs, self.idle_subsec_nanos);
        (!idle.is_zero()).then_some(idle)
    }
}

#[cfg(not(unix))]
pub(crate) fn agent(_: &AgentArgs) -> anyhow::Result<()> {
    anyhow::bail!("unlock sessions need macOS or Linux")
}

#[cfg(unix)]
fn agent_command(
    socket: &std::path::Path,
    idle: Duration,
) -> anyhow::Result<std::process::Command> {
    let mut command = std::process::Command::new(std::env::current_exe()?);
    command
        .arg("session-agent")
        .arg("--socket")
        .arg(socket)
        .arg("--idle-secs")
        .arg(idle.as_secs().to_string())
        .arg("--idle-subsec-nanos")
        .arg(idle.subsec_nanos().to_string());
    Ok(command)
}

/// Starts the agent detached from this terminal (own process group, no inherited stdio, so
/// `$(rs-pass unlock)` returns) and hands it the keys over a pipe.
#[cfg(unix)]
fn spawn(
    socket: &std::path::Path,
    idle: Duration,
    kek: &rs_pass_crypto::Kek,
    secret_key: &rs_pass_crypto::SecretKey,
    policy: Option<&crate::session::mcp::SessionPolicy>,
) -> anyhow::Result<()> {
    use std::os::unix::process::CommandExt as _;
    use std::process::Stdio;

    let export = format!(
        "{}={}; export {};\n",
        agent::ENV,
        shell_quote(&socket.to_string_lossy()),
        agent::ENV
    );
    let mut child = agent_command(socket, idle)?
        .env_remove(agent::ENV)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .process_group(0)
        .spawn()
        .context("cannot start the session agent")?;
    let started = hand_off(&mut child, kek, secret_key, policy).and_then(|()| {
        crate::write_required_stdout(export.as_bytes()).context("cannot print the session export")
    });
    if started.is_err() {
        // The socket may already belong to a replacement. Only this child is ours.
        let _ = child.kill();
        child.wait().context("cannot wait for the session agent")?;
    }
    started
}

#[cfg(unix)]
fn hand_off(
    child: &mut std::process::Child,
    kek: &rs_pass_crypto::Kek,
    secret_key: &rs_pass_crypto::SecretKey,
    policy: Option<&crate::session::mcp::SessionPolicy>,
) -> anyhow::Result<()> {
    use std::io::BufRead as _;

    let mut stdin = child.stdin.take().context("agent stdin")?;
    agent::write_keys(&mut stdin, kek, secret_key).context("cannot hand keys to the agent")?;
    if let Some(policy) = policy {
        rs_pass_bridge::write_frame(&mut stdin, &serde_json::to_vec(policy)?)?;
    }
    drop(stdin);
    let mut line = String::new();
    std::io::BufReader::new(child.stdout.take().context("agent stdout")?).read_line(&mut line)?;
    match line.trim_end() {
        "ok" => Ok(()),
        "" => anyhow::bail!("the session agent stopped"),
        error => anyhow::bail!("session agent: {error}"),
    }
}

#[cfg(not(unix))]
fn spawn(
    _: &std::path::Path,
    _: Duration,
    _: &rs_pass_crypto::Kek,
    _: &rs_pass_crypto::SecretKey,
) -> anyhow::Result<()> {
    anyhow::bail!("unlock sessions need macOS or Linux")
}

/// POSIX single quotes: the data dir may contain spaces (`Application Support`).
#[cfg(any(unix, test))]
fn shell_quote(text: &str) -> String {
    format!("'{}'", text.replace('\'', r"'\''"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn timeouts_parse() {
        assert_eq!(parse_timeout("15m"), Ok(Duration::from_mins(15)));
        assert_eq!(parse_timeout("1h"), Ok(Duration::from_hours(1)));
        assert_eq!(parse_timeout("0s"), Ok(Duration::ZERO));
        assert_eq!(parse_timeout("5"), Ok(Duration::from_mins(5)));
        assert!(parse_timeout("soon").is_err());
        assert!(parse_timeout("0.0001us").is_err());
        assert!(parse_timeout(&(u64::MAX / 60).to_string()).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn only_zero_disables_the_agent_idle_timeout() {
        use clap::Parser as _;

        for (text, expected) in [
            ("0", None),
            ("PT0.5S", Some(Duration::from_millis(500))),
            ("1s", Some(Duration::from_secs(1))),
            ("1ns", Some(Duration::from_nanos(1))),
            ("1.5s", Some(Duration::from_millis(1500))),
        ] {
            let idle = parse_timeout(text).expect("timeout");
            let cmd = agent_command(std::path::Path::new("agent.sock"), idle).expect("command");
            let argv = std::iter::once(cmd.get_program()).chain(cmd.get_args());
            let cli = crate::Cli::try_parse_from(argv).expect("agent arguments");
            let crate::Mode::Standard(command) = cli.command else {
                panic!("expected standard command");
            };
            let crate::commands::Command::SessionAgent(agent) = *command else {
                panic!("expected session-agent");
            };
            assert_eq!(agent.idle_timeout(), expected, "{text}");
        }
    }

    #[test]
    fn quotes_for_eval() {
        assert_eq!(shell_quote("/a b/it's"), r"'/a b/it'\''s'");
    }
}
