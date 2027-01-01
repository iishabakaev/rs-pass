use clap::Args;
use rs_pass_vault::Scope;

use crate::lookup::resolve;
use crate::session::Context;

#[derive(Debug, Args)]
pub(crate) struct DuplicateArgs {
    /// Item id, page URL, title or unique search match.
    item: String,
    /// Title of the copy; default "Copy of <title>".
    #[arg(long)]
    title: Option<String>,
}

/// New item with the fields of `item` in the same vault, without history or passkeys
/// (`docs/product/cli.md`). Prints the new id.
pub(crate) fn run(ctx: &mut Context, args: &DuplicateArgs) -> anyhow::Result<()> {
    let mut vault = ctx.unlock()?;
    let id = resolve(&vault, &args.item, Scope::Active)?;
    let title = match &args.title {
        Some(title) if !title.trim().is_empty() => title.trim().to_owned(),
        Some(_) => anyhow::bail!("--title must not be empty"),
        None => format!("Copy of {}", vault.get(id)?.title),
    };
    let copy = vault.duplicate(id, title)?;
    vault.record_activity(
        rs_pass_vault::ActivityAction::Created,
        rs_pass_vault::ActivitySource::Cli,
        copy,
    );
    outln!("{copy}")?;
    eprintln!("Duplicated {id}; passkeys and earlier versions are not copied.");
    Ok(())
}
