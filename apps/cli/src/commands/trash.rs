use clap::Args;
use rs_pass_vault::{ActivityAction, ActivitySource, Scope, Vault};

use super::Usage;
use crate::lookup::resolve;
use crate::session::Context;

#[derive(Debug, Args)]
pub(crate) struct ItemArg {
    /// Item id, page URL, title or unique search match.
    item: String,
}

#[derive(Debug, Args)]
pub(crate) struct PurgeArgs {
    #[command(flatten)]
    item: ItemArg,
    /// Skip the confirmation.
    #[arg(long)]
    yes: bool,
}

pub(crate) fn remove(ctx: &mut Context, args: &ItemArg) -> anyhow::Result<()> {
    let mut vault = ctx.unlock()?;
    let id = resolve(&vault, &args.item, Scope::Active)?;
    vault.trash(id)?;
    vault.record_activity(ActivityAction::Trashed, ActivitySource::Cli, id);
    eprintln!("Moved to trash: {id}");
    Ok(())
}

pub(crate) fn restore(ctx: &mut Context, args: &ItemArg) -> anyhow::Result<()> {
    let mut vault = ctx.unlock()?;
    let id = resolve(&vault, &args.item, Scope::Trash)?;
    vault.restore(id)?;
    vault.record_activity(ActivityAction::Restored, ActivitySource::Cli, id);
    eprintln!("Restored: {id}");
    Ok(())
}

pub(crate) fn purge(ctx: &mut Context, args: &PurgeArgs) -> anyhow::Result<()> {
    if !args.yes && !ctx.input.is_terminal() {
        return Err(Usage("purge needs --yes with --password-stdin".into()).into());
    }
    let mut vault = ctx.unlock()?;
    let id = resolve(&vault, &args.item.item, Scope::Trash)?;
    let title = vault.get(id)?.title;
    if !args.yes
        && !ctx
            .input
            .confirm(&format!("Delete {title:?} and its history for good?"))?
    {
        anyhow::bail!("aborted");
    }
    vault.purge(id)?;
    vault.record_activity(ActivityAction::Deleted, ActivitySource::Cli, id);
    eprintln!("Purged: {id}");
    Ok(())
}

/// Auto-purge (`docs/product/item-types.md`): after a sync round that reached the other side,
/// or on unlock of a vault that syncs nowhere. A failure only warns: the command goes on.
pub(crate) fn purge_expired(vault: &mut Vault) {
    match super::now().and_then(|now| Ok(vault.purge_expired(now)?)) {
        Ok(0) => {}
        Ok(n) => eprintln!("purged {n} item(s) in trash for over 30 days"),
        Err(e) => eprintln!("warning: expired trash items not purged: {e:#}"),
    }
}
