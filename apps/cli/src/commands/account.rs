//! `rs-pass account`: this person's identity across vaults (`docs/tech/sharing.md`).

use std::path::{Path, PathBuf};

use anyhow::{Context as _, bail};
use clap::Subcommand;
use rs_pass_crypto::SecretKey;
use rs_pass_vault::{Error, RekeyStage, Rekeyed, SyncReport, Vault};
use secrecy::{ExposeSecret, SecretString};

use crate::session::{Context, NO_HOME};

#[derive(Debug, Subcommand)]
pub(crate) enum AccountCommand {
    /// Member key to give an owner who invites you, and its safety number to compare.
    Key,
    /// New Secret Key and user keys for every vault of this account; devices with the old
    /// keys (lost, compromised) open nothing new. Other devices must join again.
    Rekey {
        /// Also write the new Emergency Kit to this file (mode 0600, must not exist).
        #[arg(long)]
        kit: Option<PathBuf>,
        /// Finish a partial change with the new Secret Key from the saved kit (prompt).
        #[arg(long, conflicts_with = "kit")]
        resume: bool,
        /// Skip the confirmation (required with --password-stdin).
        #[arg(long)]
        yes: bool,
    },
}

pub(crate) fn run(ctx: &mut Context, command: &AccountCommand) -> anyhow::Result<()> {
    match command {
        AccountCommand::Key => {
            let key = ctx.unlock()?.member_key();
            outln!("{}", key.to_text())?;
            eprintln!("safety number: {}", key.safety_number());
            Ok(())
        }
        AccountCommand::Rekey { kit, yes, resume } => rekey(ctx, kit.as_deref(), *yes, *resume),
    }
}

fn rekey(
    ctx: &mut Context,
    kit_file: Option<&Path>,
    yes: bool,
    resume: bool,
) -> anyhow::Result<()> {
    if let Some(file) = kit_file.filter(|f| f.exists()) {
        bail!("kit file already exists: {}", file.display());
    }
    let dir = rs_pass_vault::default_data_dir().context(NO_HOME)?;
    rs_pass_vault::travel::require_inactive(&dir)?;
    eprintln!(
        "Rekey from one device only, after the others synced. Keep both Emergency Kits until \
         every vault and backup has been checked."
    );
    let (password, secret_key, kek) = ctx.rekey_credentials()?;
    let paths = {
        let account = Vault::unlock_with_key(&ctx.path, &kek)?;
        rs_pass_vault::account_vaults(&dir, &account, &ctx.path)?
    };
    let saved = if resume {
        let text = ctx.password("New Secret Key from the saved Emergency Kit")?;
        Some(SecretKey::parse(text.expose_secret())?)
    } else {
        None
    };
    let action = if resume {
        "Resume this change"
    } else {
        "Change the Secret Key"
    };
    let question = format!("{action} for {} vault(s)?", paths.len());
    ctx.input.confirm_or_yes(yes, "account rekey", &question)?;
    let rekeyed = match Vault::rekey_guarded(
        &paths,
        &password,
        &secret_key,
        saved,
        |v| ctx.guard_rollback(v),
        Vault::sync_now,
        |kit| {
            if let Some(error) = super::init::deliver_kit(kit, kit_file)? {
                eprintln!("warning: {error:#}; copy the Emergency Kit above");
            }
            Ok(())
        },
    ) {
        Err(Error::Rekeyed) => bail!(
            "another device of yours already changed the Secret Key: nothing changed here; join \
             again with the new Secret Key instead"
        ),
        Err(e @ Error::Rollback { .. }) => {
            return Err(e).context("check every restored vault before using --accept-rollback");
        }
        Err(e @ (Error::KeyEpochConflict | Error::Unlock)) if !resume => {
            return Err(e).context(
                "for a partial change select an old-key file and use account rekey --resume",
            );
        }
        other => other?,
    };
    crate::session::agent::lock_all();
    after_rekey(ctx, &rekeyed, &password);
    eprintln!(
        "rekeyed {} vault(s). Store the new Emergency Kit offline.",
        rekeyed.rekeyed.len()
    );
    if !rekeyed.complete() && rekeyed.not_rekeyed.is_empty() {
        bail!(
            "rotation incomplete. Keep BOTH Emergency Kits. Run `account rekey --resume` \
               with the new key for both prompts to finish rotation"
        )
    }
    if !rekeyed.complete() {
        bail!(
            "incomplete key change. Keep BOTH Emergency Kits. Fix the failures and use \
               `rs-pass --vault <old-key file> account rekey --resume` with the saved new key"
        )
    }
    eprintln!(
        "After sync, join other trusted devices again with the new Secret Key. \
               Keep the old kit for old backups."
    );
    Ok(())
}

fn after_rekey(ctx: &Context, rekeyed: &Rekeyed, password: &SecretString) {
    for left in &rekeyed.not_rekeyed {
        let stage = match left.stage {
            RekeyStage::Skipped => "skipped",
            RekeyStage::Staged => "saved locally, switch pending",
            RekeyStage::Unconfirmed => "publication unconfirmed",
            RekeyStage::Announced => "announced, local switch pending",
        };
        let code = crate::diagnose::warning(rs_pass_diagnostics::Step::Account, &left.error);
        eprintln!(
            "warning: {} NOT rekeyed ({stage}): {} [{code}]. Use the old Secret Key.",
            left.path.display(),
            left.error
        );
    }
    for file in &rekeyed.switched {
        ctx.remember_key(file.vault_id, &rekeyed.kit.secret_key);
        eprintln!("{}: use the new Secret Key", file.path.display());
        if let Some(error) = &file.rotation_error {
            let code = crate::diagnose::warning(rs_pass_diagnostics::Step::Account, error);
            eprintln!(
                "warning: {}: rotation incomplete: {error} [{code}]",
                file.path.display()
            );
        }
    }
    for (path, opened) in rekeyed.reopen(password) {
        let result = opened.and_then(|mut vault| {
            if vault.syncs()? {
                report_sync(&path, vault.sync_now()?, |message| eprintln!("{message}"));
            }
            Ok(())
        });
        if let Err(e) = result {
            eprintln!("{}", sync_warning(&path, "reopen or sync", &e));
        }
    }
}

fn sync_warning(path: &Path, source: &str, error: &Error) -> String {
    let code = crate::diagnose::warning(rs_pass_diagnostics::Step::Account, error);
    format!(
        "warning: {}: {source}: {error} [{code}]; run `rs-pass sync` with the new Secret Key",
        path.display()
    )
}

fn report_sync(path: &Path, report: SyncReport, mut warn: impl FnMut(String)) {
    for (method, error) in report.transport_errors {
        warn(sync_warning(path, method, &error));
    }
    for (device, error) in report.errors {
        warn(sync_warning(path, &format!("device {device}"), &error));
    }
    if report.unreachable_peers > 0 {
        let code = rs_pass_diagnostics::Code {
            component: rs_pass_diagnostics::Component::Cli,
            step: rs_pass_diagnostics::Step::Account,
            cause: rs_pass_diagnostics::Cause::named("P2P", "CONNECT"),
        };
        tracing::warn!(%code, "batch step failed");
        warn(format!(
            "warning: {}: {} Direct peers unreachable [{code}]; run `rs-pass sync` with the new Secret Key",
            path.display(),
            report.unreachable_peers
        ));
    }
}

#[cfg(test)]
mod tests;
