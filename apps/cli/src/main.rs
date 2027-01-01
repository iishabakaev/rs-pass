//! `rs-pass` CLI. Behavior: `docs/product/cli.md`.

/// `println!` returning the write error instead of panicking: a reader that closed early
/// (`| head -1`) ends the command quietly (see `main`).
macro_rules! outln {
    ($($arg:tt)*) => {{
        use std::io::Write as _;
        writeln!(std::io::stdout().lock(), $($arg)*)
    }};
}

mod clipboard;
mod commands;
mod diagnose;
mod field;
mod input;
mod kind;
mod local_v2;
mod lookup;
mod secret_file;
mod session;
mod view;

use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::parser::ValueSource;
use clap::{Args, CommandFactory as _, FromArgMatches as _, Parser, Subcommand};

const GLOBAL: &str = "Global options";

const AFTER_HELP: &str = "\
Examples:
  rs-pass init --kit ~/rs-pass-kit.txt
  rs-pass --vault ./private-notes.rspass local-v2 init
  rs-pass --vault ./private-notes.rspass local-v2 add --login
  rs-pass add login --title GitHub --username alice --url https://github.com --generate
  rs-pass get GitHub --field password
  rs-pass sync attach ~/Sync/rs-pass      # other device: rs-pass sync join ~/Sync/rs-pass
  rs-pass secrets encrypt config.yaml -o config.enc.yaml

No unlock: generate, totp <otpauth-uri>, vault list, backup create (V1 only), completions, man.
No local vault (global options refused): service, connect, agent, mcp.
Docs: https://github.com/iishabakaev/rs-pass/blob/main/docs/product/cli.md";

#[derive(Debug, Parser)]
#[command(
    name = "rs-pass",
    version,
    about = "Password manager: vaults, sync, sharing, dev secrets",
    after_help = AFTER_HELP
)]
struct Cli {
    /// Path to a vault file. Required explicitly for local-v2. V1 also accepts a name
    /// or ID prefix from `vault list` and defaults to the personal vault in the data dir.
    #[arg(long, global = true, env = "RS_PASS_VAULT", help_heading = GLOBAL)]
    vault: Option<PathBuf>,
    #[command(flatten)]
    unlock: UnlockOptions,
    /// Open a restored V1 backup older than this device last saw. Sync afterwards.
    #[arg(long, global = true, help_heading = GLOBAL)]
    accept_rollback: bool,
    /// Append logs to this file (level: `RS_PASS_LOG`, default warnings and failures); without
    /// it, `RS_PASS_LOG` logs to stderr. Never secrets, names, item contents or file paths.
    #[arg(long, global = true, value_name = "FILE", help_heading = GLOBAL)]
    log_file: Option<PathBuf>,
    #[command(subcommand)]
    command: Mode,
}

#[derive(Debug, Subcommand)]
enum Mode {
    #[command(flatten)]
    Standard(Box<commands::Command>),
    /// Signed notes and logins in a separate local file. Always supply --vault <FILE>.
    #[command(name = "local-v2", subcommand, after_help = local_v2::HELP)]
    LocalV2(local_v2::Command),
}

#[derive(Debug, Args)]
struct UnlockOptions {
    /// Read credentials and secret fields as lines from stdin. Local V2 needs
    /// the Root Pin after the Secret Key. Never prompt.
    #[arg(long, global = true, help_heading = GLOBAL)]
    password_stdin: bool,
    /// Never read or store the Secret Key in the OS keystore.
    #[arg(long, global = true, help_heading = GLOBAL)]
    no_keystore: bool,
    /// Read the V1 Secret Key from this file (mode 0600) before the keystore.
    /// With --password-stdin no Secret Key line is read.
    #[arg(
        long,
        global = true,
        env = "RS_PASS_SECRET_KEY_FILE",
        help_heading = GLOBAL
    )]
    secret_key_file: Option<PathBuf>,
    /// Unlock V1 using the master password and this vault's enrolled hardware key.
    #[arg(long, global = true, conflicts_with = "secret_key_file", help_heading = GLOBAL)]
    yubikey: bool,
}

/// Ids of the global options.
const GLOBAL_IDS: [&str; 6] = [
    "vault",
    "password_stdin",
    "no_keystore",
    "secret_key_file",
    "yubikey",
    "accept_rollback",
];

fn main() -> ExitCode {
    let matches = Cli::command().get_matches();
    let cli = Cli::from_arg_matches(&matches).unwrap_or_else(|e| e.exit());
    let (step, required_output) = match &cli.command {
        Mode::Standard(command) => (
            diagnose::step(command),
            matches!(**command, commands::Command::Unlock(_)),
        ),
        Mode::LocalV2(command) => (
            Some(command.step()),
            matches!(command, local_v2::Command::Init),
        ),
    };
    match run(cli, &matches) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) if !required_output && closed_stdout(&error) => ExitCode::SUCCESS,
        Err(error) => {
            match diagnose::code(step, &error) {
                Some(code) => {
                    tracing::error!(%code, "command failed");
                    eprintln!("error: {error:#} [{code}]");
                }
                None => eprintln!("error: {error:#}"),
            }
            if error.is::<commands::Usage>() {
                ExitCode::from(2)
            } else {
                ExitCode::FAILURE
            }
        }
    }
}

fn run(cli: Cli, matches: &clap::ArgMatches) -> anyhow::Result<()> {
    let explicit = |id: &str| matches.value_source(id) == Some(ValueSource::CommandLine);
    let command = match cli.command {
        Mode::LocalV2(command) => {
            let path = cli.vault.filter(|_| explicit("vault")).ok_or_else(|| {
                commands::Usage("local-v2 requires an explicit --vault <FILE>".into())
            })?;
            if cli.accept_rollback || cli.unlock.yubikey || cli.unlock.secret_key_file.is_some() {
                return Err(commands::Usage(
                    "local-v2 refuses --accept-rollback, --yubikey and --secret-key-file".into(),
                )
                .into());
            }
            command.check_path(&path, cli.log_file.as_deref())?;
            init_logging(cli.log_file.as_deref())?;
            return command.run(&path, cli.unlock.password_stdin);
        }
        Mode::Standard(command) => *command,
    };
    let globals_given = GLOBAL_IDS.iter().any(|id| explicit(id));
    check_selection(&command, cli.vault.as_deref(), explicit("vault"))?;
    init_logging(cli.log_file.as_deref())?;
    if let Some(result) = commands::run_machine(&command, globals_given) {
        return result;
    }
    let mut ctx = session::Context::new(
        cli.vault,
        cli.unlock.password_stdin,
        cli.unlock.no_keystore,
        cli.unlock.secret_key_file,
        cli.accept_rollback,
    )?;
    ctx.yubikey = cli.unlock.yubikey;
    commands::run(&mut ctx, command)
}

fn check_selection(
    command: &commands::Command,
    path: Option<&Path>,
    explicit: bool,
) -> anyhow::Result<()> {
    use commands::Command;

    // Machine commands have no implicit vault. Keep them independent of the profile.
    if !explicit
        && matches!(
            command,
            Command::Service(_)
                | Command::Connect(_)
                | Command::Agent(_)
                | Command::Mcp(_)
                | Command::Lock
                | Command::SessionAgent(_)
                | Command::ClearClipboard(_)
                | Command::Man
                | Command::Completions(_)
        )
    {
        return Ok(());
    }
    if let Some(path) = path {
        session::require_v1(path)?;
    } else if let Some(path) = rs_pass_vault::default_path() {
        session::require_v1(&path)?;
    }
    Ok(())
}

fn init_logging(file: Option<&Path>) -> anyhow::Result<()> {
    rs_pass_diagnostics::logs::init_cli(file)
        .map_err(|error| commands::Usage(error.to_string()).into())
}

/// The reader of stdout went away; nothing left to tell it.
fn closed_stdout(error: &anyhow::Error) -> bool {
    error.chain().any(|e| {
        e.downcast_ref::<std::io::Error>()
            .is_some_and(|e| e.kind() == std::io::ErrorKind::BrokenPipe)
    })
}

/// Stdout suppresses bad-descriptor errors. For required output, write directly to
/// the same destination and let the caller decide whether a fallback succeeded.
fn write_required_stdout(bytes: &[u8]) -> std::io::Result<()> {
    let stdout = std::io::stdout().lock();
    #[cfg(unix)]
    {
        use std::os::fd::AsFd as _;
        write_and_flush(
            std::fs::File::from(stdout.as_fd().try_clone_to_owned()?),
            bytes,
        )
    }
    #[cfg(windows)]
    {
        use std::io::IsTerminal as _;
        use std::os::windows::io::{AsHandle as _, AsRawHandle as _};

        let handle = stdout.as_raw_handle();
        if handle.is_null() || handle == windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE {
            return Err(std::io::Error::other("invalid stdout handle"));
        }
        // Keep Rust's UTF-16 conversion for a Windows console.
        if !stdout.is_terminal() {
            return write_and_flush(
                std::fs::File::from(stdout.as_handle().try_clone_to_owned()?),
                bytes,
            );
        }
    }
    #[cfg(not(unix))]
    {
        write_and_flush(stdout, bytes)
    }
}

fn write_and_flush(mut writer: impl std::io::Write, bytes: &[u8]) -> std::io::Result<()> {
    writer.write_all(bytes)?;
    writer.flush()
}

#[cfg(test)]
mod tests {
    use clap::CommandFactory as _;

    use super::Cli;

    /// Paths of visible subcommands and arguments without help text.
    fn missing_help(cmd: &clap::Command, path: &str, out: &mut Vec<String>) {
        for arg in cmd.get_arguments().filter(|a| !a.is_hide_set()) {
            if arg.get_help().is_none() {
                out.push(format!("{path} {}", arg.get_id()));
            }
        }
        for sub in cmd.get_subcommands().filter(|s| !s.is_hide_set()) {
            let sub_path = format!("{path} {}", sub.get_name());
            if sub.get_about().is_none() {
                out.push(sub_path.clone());
            }
            missing_help(sub, &sub_path, out);
        }
    }

    #[test]
    fn every_arg_and_subcommand_has_help() {
        Cli::command().debug_assert();
        let mut cmd = Cli::command();
        cmd.build();
        let mut missing = Vec::new();
        missing_help(&cmd, "rs-pass", &mut missing);
        assert!(missing.is_empty(), "no help text: {missing:#?}");
    }
}
