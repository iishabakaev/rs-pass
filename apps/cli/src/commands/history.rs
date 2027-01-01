use anyhow::Context as _;
use clap::{Args, Subcommand};
use rs_pass_model::{Hlc, Item};
use rs_pass_vault::Scope;
use serde::Serialize;

use crate::field::{self, item_fields};
use crate::lookup::resolve;
use crate::session::Context;
use crate::view;

#[derive(Debug, Args)]
#[command(args_conflicts_with_subcommands = true, subcommand_negates_reqs = true)]
pub(crate) struct HistoryArgs {
    #[command(subcommand)]
    action: Option<HistoryAction>,
    /// Item id, page URL, title or unique search match.
    #[arg(required = true)]
    item: Option<String>,
    /// JSON (`docs/product/cli.md` § Output).
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Serialize)]
struct RevisionOut {
    revision: String,
    device: String,
    device_name: Option<String>,
    this_device: bool,
    modified_ms: i64,
    title: String,
    /// Fields that differ in the next newer version (the current one for the newest).
    changed: Vec<String>,
}

#[derive(Debug, Subcommand)]
enum HistoryAction {
    /// Make an earlier revision the current version.
    Restore {
        /// Item id, page URL, title or unique search match.
        item: String,
        /// Revision as listed by `history` (`wall_ms.counter` or `wall_ms.counter@device_id`).
        revision: String,
    },
}

pub(crate) fn run(ctx: &mut Context, args: &HistoryArgs) -> anyhow::Result<()> {
    match (&args.action, &args.item) {
        (Some(HistoryAction::Restore { item, revision }), _) => restore(ctx, item, revision),
        (None, Some(item)) => list(ctx, item, args.json),
        (None, None) => anyhow::bail!("item is required"),
    }
}

fn list(ctx: &mut Context, query: &str, json: bool) -> anyhow::Result<()> {
    let vault = ctx.unlock()?;
    let id = resolve(&vault, query, Scope::All)?;
    let devices = vault.devices()?;
    let history = vault.history_with_ids(id)?;
    let current = vault.get(id)?;
    let newer = std::iter::once(&current).chain(history.iter().map(|(_, r)| &r.item));
    let out: Vec<RevisionOut> = history
        .iter()
        .zip(newer)
        .map(|((token, rev), newer)| {
            let device = devices.iter().find(|d| d.id == rev.device);
            RevisionOut {
                revision: token.clone(),
                device: rev.device.to_string(),
                device_name: device.and_then(|d| d.name.clone().or_else(|| d.platform.clone())),
                this_device: device.is_some_and(|d| d.current),
                modified_ms: rev.item.modified.0,
                title: rev.item.title.clone(),
                changed: changed(&rev.item, newer),
            }
        })
        .collect();
    if json {
        return view::json(&out);
    }
    let header = ["REVISION", "DATE", "DEVICE", "TITLE", "CHANGED"];
    let rows: Vec<Vec<String>> = out
        .into_iter()
        .map(|r| {
            let mark = if r.this_device { "*" } else { "" };
            let device = r
                .device_name
                .unwrap_or_else(|| r.device.get(..8).unwrap_or(&r.device).to_owned());
            vec![
                r.revision,
                view::local_date(r.modified_ms),
                format!("{device}{mark}"),
                r.title,
                r.changed.join(", "),
            ]
        })
        .collect();
    view::table(&header, &rows)?;
    Ok(())
}

/// Names of the fields whose values differ between `old` and `newer`; values never printed.
fn changed(old: &Item, newer: &Item) -> Vec<String> {
    let (old, newer) = (item_fields(old), item_fields(newer));
    let mut names: Vec<String> = Vec::new();
    for f in old.iter().chain(&newer) {
        let a = field::find(&old, &f.name).and_then(|f| f.value.as_deref());
        let b = field::find(&newer, &f.name).and_then(|f| f.value.as_deref());
        if a != b && !names.iter().any(|n| *n == f.name) {
            names.push(f.name.to_string());
        }
    }
    names
}

fn restore(ctx: &mut Context, query: &str, revision: &str) -> anyhow::Result<()> {
    let (clock, device) = match revision.split_once('@') {
        Some((clock, device)) => (
            clock,
            Some(
                device
                    .parse()
                    .map_err(|_| anyhow::anyhow!("invalid revision device"))?,
            ),
        ),
        None => (revision, None),
    };
    let hlc = parse_revision(clock)?;
    let mut vault = ctx.unlock()?;
    let id = resolve(&vault, query, Scope::All)?;
    vault
        .restore_revision_from(id, hlc, device)
        .map_err(|e| match e {
            rs_pass_vault::Error::RevisionNotFound { .. } => {
                anyhow::anyhow!("{e}; see `rs-pass history {query:?}`")
            }
            e => e.into(),
        })?;
    vault.record_activity(
        rs_pass_vault::ActivityAction::Restored,
        rs_pass_vault::ActivitySource::Cli,
        id,
    );
    eprintln!("Restored revision {revision} of {id}");
    Ok(())
}

fn parse_revision(text: &str) -> anyhow::Result<Hlc> {
    let parse = || {
        let (wall, counter) = text.split_once('.')?;
        Some(Hlc::new(wall.parse().ok()?, counter.parse().ok()?))
    };
    parse().with_context(|| format!("revision {text:?}: expected wall_ms.counter"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn revision_parses_wall_and_counter() -> anyhow::Result<()> {
        assert_eq!(parse_revision("1700.3")?, Hlc::new(1700, 3));
        assert!(parse_revision("1700").is_err());
        assert!(parse_revision("x.1").is_err());
        Ok(())
    }
}
