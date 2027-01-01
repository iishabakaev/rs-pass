use clap::Args;
use rs_pass_model::IndexTier;
use rs_pass_vault::Scope;

use crate::kind::KindArg;
use crate::session::Context;
use crate::view;

/// Filters shared by `list` and `search`.
#[derive(Debug, Args)]
pub(crate) struct Filters {
    /// Only items of this type.
    #[arg(long)]
    kind: Option<KindArg>,
    /// Only items with this tag; repeat for items with all of them.
    #[arg(long = "tag")]
    tags: Vec<String>,
    /// Only favorites.
    #[arg(long)]
    favorite: bool,
    /// Items in trash instead of active ones.
    #[arg(long)]
    trash: bool,
    /// JSON (`docs/product/cli.md` § Output).
    #[arg(long)]
    json: bool,
}

impl Filters {
    const fn scope(&self) -> Scope {
        if self.trash {
            Scope::Trash
        } else {
            Scope::Active
        }
    }

    fn print(&self, rows: Vec<IndexTier>) -> anyhow::Result<()> {
        let rows: Vec<IndexTier> = rows
            .into_iter()
            .filter(|r| self.kind.is_none_or(|k| k.item_type() == r.item_type))
            .filter(|r| self.tags.iter().all(|t| r.tags.contains(t)))
            .filter(|r| !self.favorite || r.favorite)
            .collect();
        view::rows(&rows, self.json)
    }
}

#[derive(Debug, Args)]
pub(crate) struct ListArgs {
    #[command(flatten)]
    filters: Filters,
}

#[derive(Debug, Args)]
pub(crate) struct SearchArgs {
    /// Words to match fuzzily against titles, usernames, URLs and tags.
    query: String,
    #[command(flatten)]
    filters: Filters,
}

pub(crate) fn list(ctx: &mut Context, args: &ListArgs) -> anyhow::Result<()> {
    let vault = ctx.unlock()?;
    args.filters.print(vault.list(args.filters.scope())?)
}

pub(crate) fn search(ctx: &mut Context, args: &SearchArgs) -> anyhow::Result<()> {
    let vault = ctx.unlock()?;
    args.filters
        .print(vault.search(&args.query, args.filters.scope())?)
}
