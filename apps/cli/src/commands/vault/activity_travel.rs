use std::path::Path;

use anyhow::{Context as _, bail};
use clap::Subcommand;
use rs_pass_vault::{Vault, find_vault_in, travel};

use crate::session::Context;

#[derive(Debug, Subcommand)]
pub(crate) enum TravelCommand {
    /// Check whether this profile is in travel mode.
    Status,
    /// Hide the selected vaults after authenticating with the Personal vault credentials.
    Enable {
        /// Local vault names or ID prefixes.
        #[arg(required = true)]
        vaults: Vec<String>,
    },
    /// Restore all vaults hidden by travel mode.
    Disable,
}

pub(super) fn travel(ctx: &mut Context, dir: &Path, command: TravelCommand) -> anyhow::Result<()> {
    if matches!(command, TravelCommand::Status) {
        let active = !travel::hidden(dir)?.is_empty();
        outln!("{}", if active { "active" } else { "inactive" })?;
        return Ok(());
    }
    if ctx.path.canonicalize()? != dir.join("vault.rspass").canonicalize()? {
        bail!("travel mode changes require the Personal vault");
    }
    let (_, _, kek) = ctx.credentials()?;
    match command {
        TravelCommand::Status => unreachable!(),
        TravelCommand::Enable { vaults } => {
            let ids = vaults
                .iter()
                .map(|name| {
                    find_vault_in(dir, name)?
                        .map(|file| file.id)
                        .context("selected vault is unavailable")
                })
                .collect::<anyhow::Result<Vec<_>>>()?;
            travel::enable(dir, &kek, &ids)?;
            for id in ids {
                if rs_pass_vault::remove_locked_index(dir, id).is_err() {
                    tracing::warn!(code = "RSP-TRAVEL-INDEX", "locked index cleanup failed");
                }
            }
        }
        TravelCommand::Disable => travel::disable(dir, &kek)?,
    }
    if let Some(socket) = crate::session::agent::from_env() {
        crate::session::agent::lock(&socket);
    }
    Ok(())
}

pub(super) fn activity(vault: &Vault, json: bool) -> anyhow::Result<()> {
    let entries = vault.human_activity()?;
    if json {
        let rows = entries
            .iter()
            .map(|entry| {
                serde_json::json!({
                    "at_ms": entry.at.0,
                    "item_id": entry.item.to_string(),
                    "action": entry.action.as_str(),
                    "source": entry.source.as_str(),
                    "device_id": entry.device.to_string(),
                    "member": entry.member,
                })
            })
            .collect::<Vec<_>>();
        outln!("{}", serde_json::to_string(&rows)?)?;
    } else {
        for entry in entries {
            let at = jiff::Timestamp::from_millisecond(entry.at.0)?;
            outln!(
                "{}\t{}\t{}\t{}\t{}\t{}",
                at,
                entry.action.as_str(),
                entry.source.as_str(),
                entry.item,
                entry.device,
                entry.member.as_deref().unwrap_or("-")
            )?;
        }
    }
    Ok(())
}
