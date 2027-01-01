//! Foreground machine agent: private files or supervised command environments.

#[cfg(any(unix, windows))]
mod environment;
#[cfg(any(unix, windows))]
mod references;
#[cfg(any(unix, windows))]
mod snapshot;
#[cfg(any(unix, windows))]
mod stop;

#[cfg(any(unix, windows))]
const MAX_BYTES: usize = 16 * 1024 * 1024;

#[cfg(any(unix, windows))]
struct Binding {
    name: String,
    reference: String,
}

use std::path::PathBuf;

use clap::Args;

use super::secrets::FormatArg;
use super::service::TokenArgs;

#[derive(Debug, Clone, Args)]
pub(crate) struct AgentArgs {
    #[command(flatten)]
    token: TokenArgs,
    /// JSON property or template binding and service reference; at most 64 unique names.
    #[arg(
        long = "field",
        value_name = "NAME=REFERENCE",
        required_unless_present_any = ["secrets_file", "environment"],
        conflicts_with_all = ["secrets_file", "format", "resolve", "environment"]
    )]
    fields: Vec<String>,
    /// UTF-8 literal template with {{NAME}} placeholders; publishes secrets.txt.
    #[arg(long, requires = "fields", conflicts_with_all = ["secrets_file", "format", "resolve"])]
    template: Option<PathBuf>,
    /// Encrypted repository file addressed to this service account; reread each cycle.
    #[arg(long, conflicts_with_all = ["fields", "template"])]
    secrets_file: Option<PathBuf>,
    /// Encrypted file format; default: from its extension.
    #[arg(long, value_enum, requires = "secrets_file")]
    format: Option<FormatArg>,
    /// Resolve the encrypted file's references through fresh server reads each cycle.
    #[arg(long, requires = "secrets_file")]
    resolve: bool,
    /// Supervise a foreground command with these fields as environment variables.
    #[arg(
        long = "env",
        value_name = "NAME=REFERENCE",
        requires = "command",
        conflicts_with_all = ["fields", "template", "secrets_file", "format", "resolve", "output_dir"]
    )]
    environment: Vec<String>,
    /// Foreground command and literal arguments, after `--`; requires --env.
    #[arg(last = true, requires = "environment")]
    command: Vec<String>,
    /// New private directory for the snapshot. Its parent must already exist.
    #[arg(long, required_unless_present = "environment")]
    output_dir: Option<PathBuf>,
    /// Seconds between fresh pulls; an error stops delivery and the agent.
    #[arg(long, default_value_t = 60, value_parser = clap::value_parser!(u64).range(1..=86400))]
    refresh: u64,
}

pub(crate) fn run(args: &AgentArgs) -> anyhow::Result<()> {
    #[cfg(any(unix, windows))]
    if !args.environment.is_empty() {
        return environment::run(args);
    }
    #[cfg(any(unix, windows))]
    return snapshot::run(args);
    #[cfg(not(any(unix, windows)))]
    {
        let _ = args;
        Err(super::Usage("agent is unsupported on this platform".into()).into())
    }
}
