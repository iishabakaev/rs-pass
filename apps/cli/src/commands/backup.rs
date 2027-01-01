//! `rs-pass backup`: consistent copies of the vault file and restoring one
//! (`docs/product/sync.md` § Backup).

use std::path::PathBuf;

use anyhow::Context as _;
use clap::Subcommand;

use crate::session::Context;

#[derive(Debug, Subcommand)]
pub(crate) enum BackupCommand {
    /// Copy the --vault vault to a new file (mode 0600), consistent even while in use. No
    /// password needed: the copy is as encrypted as the vault.
    Create {
        /// Backup file to create; must not exist.
        file: PathBuf,
    },
    /// Keep an independent copy first. Restore a backup and retain the current file
    /// as `<vault>.before-restore`. Sync can reapply published deletions. Unpublished
    /// changes may exist only in the replaced file. Direct may wait for a peer.
    Restore {
        /// Backup file made by `backup create`.
        file: PathBuf,
        /// Skip the confirmation (required with --password-stdin).
        #[arg(long)]
        yes: bool,
    },
}

pub(crate) fn run(ctx: &mut Context, command: &BackupCommand) -> anyhow::Result<()> {
    match command {
        BackupCommand::Create { file } => {
            if rs_pass_vault::Vault::server_migration_required(&ctx.path)? {
                anyhow::bail!(
                    "run `rs-pass sync status` once to protect the old server address, then retry backup"
                );
            }
            let copy = rs_pass_vault::backup(&ctx.path, file)
                .with_context(|| format!("back up {} to {}", ctx.path.display(), file.display()))?;
            eprintln!(
                "backup of {:?} ({}) written to {}",
                copy.name,
                copy.id,
                file.display()
            );
            Ok(())
        }
        BackupCommand::Restore { file, yes } => {
            crate::session::require_v1(file)?;
            let replacing = ctx.path.try_exists()?;
            if replacing {
                let current = rs_pass_vault::Vault::peek(&ctx.path)?;
                ctx.input.confirm_or_yes(
                    *yes,
                    "backup restore",
                    &format!(
                        "Keep an independent copy first. Sync can reapply published deletions. \
                         Unpublished edits may exist only in the replaced file. \
                         Replace vault {:?} ({}) with {}?",
                        current.name,
                        current.id,
                        file.display()
                    ),
                )?;
            }
            rs_pass_vault::restore(file, &ctx.path)
                .with_context(|| format!("restore {}", file.display()))?;
            eprintln!("restored locally: {}", ctx.path.display());
            if replacing {
                let kept = rs_pass_vault::before_restore(&ctx.path);
                eprintln!(
                    "keep the replaced file at {} until you verify your changes",
                    kept.display()
                );
            }
            ctx.accept_rollback();
            let mut vault = ctx.unlock().context("local file installed but unlock failed. Use the backup credentials and retry `rs-pass sync` if attached")?;
            if !vault.syncs()? {
                eprintln!(
                    "no sync methods configured in this backup. Check other copies for later edits."
                );
                return Ok(());
            }
            let pending = vault.restore_pending()?;
            let result = vault.sync_now();
            super::sync::report_recovery(&vault, &pending, result, std::io::stderr())
        }
    }
}
