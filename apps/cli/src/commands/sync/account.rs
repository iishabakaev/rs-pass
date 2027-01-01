//! `sync … --all`: every vault of the account, opened with one master password and Secret Key
//! (`docs/product/sync.md` § Several vaults). A failing or slow vault does not stop the others.

use anyhow::{Context as _, bail};
use rs_pass_vault::{Vault, each_vault};

use super::{AttachArgs, JoinArgs, Status, attach_vault, print_status, synced};
use crate::commands::Usage;
use crate::session::{Context, NO_HOME};

/// `--vault` first, then the account's other vaults in the data dir; a file that does not
/// open is reported and left out.
fn vaults(ctx: &mut Context) -> anyhow::Result<Vec<Vault>> {
    let dir = rs_pass_vault::default_data_dir().context(NO_HOME)?;
    let hidden = rs_pass_vault::travel::hidden(&dir)?;
    let hidden_anchor = ctx.path == dir.join("vault.rspass")
        && !hidden.is_empty()
        && hidden.contains(&Vault::peek_id(&ctx.path)?);
    let (first, kek) = if hidden_anchor {
        let (_, _, kek) = ctx.credentials()?;
        (Vault::unlock_account_anchor(&ctx.path, &kek)?, kek)
    } else {
        let (vault, kek, _) = ctx.unlock_account()?;
        (vault, kek)
    };
    let paths = rs_pass_vault::account_vaults(&dir, &first, &ctx.path)?;
    let mut out: Vec<_> = (!hidden_anchor).then_some(first).into_iter().collect();
    for path in paths.iter().skip(1) {
        match ctx.open_with(path, &kek) {
            Ok(vault) => out.push(vault),
            Err(e) => eprintln!("warning: {} not opened: {e:#}", path.display()),
        }
    }
    Ok(out)
}

fn header(vault: &Vault) -> std::io::Result<()> {
    let name = vault.name().unwrap_or_default();
    outln!("vault {} {name}", vault.id())
}

/// `--json`: one array of [`Status`].
pub(super) fn status(ctx: &mut Context, json: bool) -> anyhow::Result<()> {
    let vaults = vaults(ctx)?;
    if json {
        let out = vaults
            .iter()
            .map(Status::of)
            .collect::<anyhow::Result<Vec<_>>>()?;
        return crate::view::json(&out);
    }
    for vault in vaults {
        header(&vault)?;
        print_status(&vault)?;
    }
    Ok(())
}

/// Every vault that syncs, [`rs_pass_vault::VAULTS_AT_ONCE`] at a time; the others are
/// skipped. Reports print in vault order once all are done. Fails if none syncs.
pub(super) fn now(ctx: &mut Context) -> anyhow::Result<()> {
    let mut syncing = Vec::new();
    for vault in vaults(ctx)? {
        if vault.syncs()? {
            syncing.push(vault);
        }
    }
    if syncing.is_empty() {
        bail!("no vault syncs; run `rs-pass sync attach … --all`");
    }
    let mut failed = 0_usize;
    let rounds = each_vault(syncing, |mut vault| {
        let result = vault
            .restore_pending()
            .map(|before| (before, vault.sync_now()));
        (vault, result)
    });
    for (mut vault, result) in rounds {
        header(&vault)?;
        match result {
            Ok((before, result)) if !before.is_empty() => {
                if let Err(e) =
                    super::report_recovery(&vault, &before, result, std::io::stdout().lock())
                {
                    failed += 1;
                    eprintln!("error: vault {}: {e:#}", vault.id());
                }
            }
            Ok((_, Ok(report))) => {
                synced(&mut vault, &report)?;
                failed += usize::from(!report.transport_errors.is_empty());
            }
            Err(e) | Ok((_, Err(e))) => {
                failed += 1;
                eprintln!("error: vault {}: {e:#}", vault.id());
            }
        }
    }
    if failed > 0 {
        bail!("{failed} vault(s) did not sync");
    }
    Ok(())
}

/// Every vault that syncs nowhere yet. The first failure stops everything while nothing is
/// attached (the same failure would repeat); later ones are reported per vault.
pub(super) fn attach(ctx: &mut Context, args: &AttachArgs) -> anyhow::Result<()> {
    let mut attached = 0_usize;
    let mut failed = 0_usize;
    for mut vault in vaults(ctx)? {
        let name = vault.name().unwrap_or_default();
        if vault.syncs()? {
            eprintln!("skipped {name}: already syncs");
            continue;
        }
        header(&vault)?;
        match attach_vault(&mut vault, args) {
            Ok(()) => attached += 1,
            Err(e) if attached == 0 => return Err(e.context(format!("vault {name}"))),
            Err(e) => {
                failed += 1;
                eprintln!("error: vault {name}: {e:#}");
                continue;
            }
        }
        if !args.p2p {
            match vault.sync_now() {
                Ok(report) => {
                    synced(&mut vault, &report)?;
                    failed += usize::from(!report.transport_errors.is_empty());
                }
                Err(e) => {
                    failed += 1;
                    eprintln!(
                        "warning: vault {name} attached, first sync failed: {e:#}. Retry `rs-pass sync`"
                    );
                }
            }
        }
    }
    if failed > 0 {
        bail!("{failed} vault(s) could not attach or finish the first sync");
    }
    if attached == 0 {
        eprintln!("nothing to attach: every vault already syncs");
    }
    Ok(())
}

/// `sync join --all <folder>`: every vault of the folder this account may open (its own, and
/// those shared with it) into the data dir. A new device (no `--vault` file yet) first joins
/// one of its own with the master password and Secret Key. Other accounts' vaults there are
/// skipped; a failing vault does not stop the others.
pub(super) fn join(ctx: &mut Context, args: &JoinArgs) -> anyhow::Result<()> {
    let Some(folder) = &args.folder else {
        return Err(Usage(
            "--all joins from a folder; a server lists no vaults: join each with --vault-id".into(),
        )
        .into());
    };
    let dir = rs_pass_vault::default_data_dir().context(NO_HOME)?;
    let mut partial = 0_usize;
    let first = if ctx.path.exists() {
        ctx.unlock()?
    } else {
        let (vault, report) = super::join_new(ctx, |path, password, key| {
            Vault::join_any_with_report(folder, path, password, key)
        })?;
        eprintln!("joined vault {} as a new device", vault.id());
        if let Err(e) = super::first_exchange(&vault, &report) {
            eprintln!("{e}");
            partial += 1;
        }
        vault
    };
    let (mut joined, mut foreign, mut failed) = (0_usize, 0_usize, 0_usize);
    for (id, vault_dir) in rs_pass_vault::folder_vaults(folder)? {
        if id == first.id() {
            continue;
        }
        match first.join_shared_with_report(
            first.kek(),
            &vault_dir,
            &rs_pass_vault::vault_path_in(&dir, id),
        ) {
            Ok((vault, report)) => {
                joined += 1;
                eprintln!(
                    "joined vault {id} ({} items)",
                    vault.list(rs_pass_vault::Scope::All)?.len()
                );
                if let Err(e) = super::first_exchange(&vault, &report) {
                    eprintln!("{e}");
                    partial += 1;
                }
            }
            Err(rs_pass_vault::Error::Exists(_)) => {}
            Err(rs_pass_vault::Error::NotMember) => foreign += 1,
            Err(e) => {
                failed += 1;
                eprintln!("error: vault {id}: {e:#}");
            }
        }
    }
    if foreign > 0 {
        eprintln!("skipped {foreign} vault(s) of other accounts not shared with you");
    }
    if failed + partial > 0 {
        bail!("{failed} vault(s) not joined, {partial} joined with incomplete sync");
    }
    if joined == 0 {
        eprintln!("no further vaults to join");
    }
    Ok(())
}
