//! `rs-pass completions <shell>` and `rs-pass man`: generated from the command tree, so they
//! never go stale. Buffered first: a reader that closes early (`| head -1`) is a write error
//! here, not a panic in the generator.

use std::io::Write as _;

use clap::{Args, CommandFactory as _};
use clap_complete::Shell;

#[derive(Debug, Args)]
pub(crate) struct CompletionsArgs {
    /// Shell to print the completion script for.
    shell: Shell,
}

pub(crate) fn completions(args: &CompletionsArgs) -> anyhow::Result<()> {
    let mut buf = Vec::new();
    clap_complete::generate(args.shell, &mut crate::Cli::command(), "rs-pass", &mut buf);
    std::io::stdout().write_all(&buf)?;
    Ok(())
}

pub(crate) fn man() -> anyhow::Result<()> {
    let mut buf = Vec::new();
    clap_mangen::Man::new(crate::Cli::command()).render(&mut buf)?;
    std::io::stdout().write_all(&buf)?;
    Ok(())
}
