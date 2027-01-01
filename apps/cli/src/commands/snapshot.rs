use std::time::Duration;

use anyhow::{Context as _, bail};
use clap::{Args, Subcommand};
use rs_pass_model::ShareId;
use rs_pass_vault::sharing::{Issued, ShareLink, Summary};
use rs_pass_vault::{MemberKey, Scope};
use secrecy::{ExposeSecret, SecretString};

use crate::lookup::resolve;
use crate::session::Context;

#[derive(Debug, Subcommand)]
pub(crate) enum ShareCommand {
    /// Create a link to one active item in the selected server-attached vault.
    Create(Create),
    /// Issue a delayed emergency invitation for selected items.
    Emergency(Emergency),
    /// List unexpired grants and links in the selected source vault.
    List,
    /// Revoke a share from the selected source vault.
    Revoke {
        /// Share ID shown by the list command.
        id: ShareId,
    },
    /// Paste a link and save a copy of its item in the selected vault.
    Open,
    /// Paste an emergency invitation to request access or see its ready time.
    Request,
    /// Paste an emergency invitation to save the snapshot in the selected vault after the wait.
    Claim,
}

#[derive(Debug, Args)]
pub(crate) struct Create {
    /// Title or ID of the item to share.
    item: String,
    /// Hours before the link expires.
    #[arg(long, default_value_t = 24)]
    expires_hours: u32,
    /// Maximum successful openings of the link.
    #[arg(long, default_value_t = 1)]
    openings: u32,
    /// Prompt for a separate passphrase.
    #[arg(long)]
    passphrase: bool,
}

#[derive(Debug, Args)]
pub(crate) struct Emergency {
    /// Titles or IDs of the items to escrow.
    #[arg(num_args = 0..)]
    items: Vec<String>,
    /// Escrow supported items from this entire vault and refresh on ordinary server sync.
    #[arg(long, conflicts_with = "items")]
    whole_vault: bool,
    /// Contact's public rsmk1 member key.
    #[arg(long)]
    contact_key: String,
    /// The safety number verified with the contact, with or without spaces.
    #[arg(long)]
    safety_number: String,
    /// Hours the contact must wait after requesting access.
    #[arg(long, default_value_t = 48)]
    delay_hours: u32,
    /// Hours before the invitation expires.
    #[arg(long, default_value_t = 720)]
    expires_hours: u32,
}

pub(crate) fn run(ctx: &mut Context, command: ShareCommand) -> anyhow::Result<()> {
    match command {
        ShareCommand::Create(args) => create(ctx, &args),
        ShareCommand::Emergency(args) => emergency(ctx, &args),
        ShareCommand::List => {
            for share in ctx.unlock()?.snapshot_shares()? {
                print_status(share)?;
            }
            Ok(())
        }
        ShareCommand::Revoke { id } => Ok(ctx.unlock()?.revoke_snapshot_share(id)?),
        ShareCommand::Open | ShareCommand::Request | ShareCommand::Claim => receive(ctx, &command),
    }
}

fn create(ctx: &mut Context, args: &Create) -> anyhow::Result<()> {
    let vault = ctx.unlock_fresh()?;
    let item = resolve(&vault, &args.item, Scope::Active)?;
    let passphrase = args
        .passphrase
        .then(|| secret(ctx, "Share passphrase"))
        .transpose()?;
    print_issued(&vault.issue_share_link(
        item,
        hours(args.expires_hours),
        args.openings,
        passphrase.as_ref(),
    )?)
}

fn emergency(ctx: &mut Context, args: &Emergency) -> anyhow::Result<()> {
    let mut vault = ctx.unlock_fresh()?;
    let key =
        MemberKey::parse(&args.contact_key).map_err(|_| rs_pass_vault::Error::ShareInvalid)?;
    if !key
        .safety_number()
        .split_whitespace()
        .collect::<String>()
        .eq(&args.safety_number.split_whitespace().collect::<String>())
    {
        bail!("contact safety number does not match");
    }
    if args.whole_vault {
        return print_issued(&vault.issue_vault_escrow(
            &key,
            hours(args.delay_hours),
            hours(args.expires_hours),
        )?);
    }
    let items = args
        .items
        .iter()
        .map(|item| resolve(&vault, item, Scope::Active))
        .collect::<anyhow::Result<Vec<_>>>()?;
    print_issued(&vault.issue_emergency_share(
        &items,
        &key,
        hours(args.delay_hours),
        hours(args.expires_hours),
    )?)
}

fn receive(ctx: &mut Context, command: &ShareCommand) -> anyhow::Result<()> {
    let mut vault = ctx.unlock()?;
    let link = ShareLink::parse(&secret(ctx, "Paste share link")?)?;
    let added = match command {
        ShareCommand::Open => {
            let passphrase = link
                .requires_passphrase()
                .then(|| secret(ctx, "Share passphrase"))
                .transpose()?;
            vault.open_snapshot_share(&link, passphrase.as_ref())?
        }
        ShareCommand::Request => return print_status(vault.request_emergency_share(&link)?),
        ShareCommand::Claim => vault.claim_emergency_share(&link)?,
        _ => unreachable!("only receive commands enter this function"),
    };
    outln!("Saved {added} item(s).")?;
    Ok(())
}

fn print_status(s: Summary) -> anyhow::Result<()> {
    let mode = if s.escrow { "escrow" } else { "emergency" };
    if s.delay_ms == 0 {
        outln!(
            "{}\tlink\texpires_ms={}\topenings={}",
            s.id,
            s.expires_ms,
            s.openings
        )?;
    } else if let Some(ready) = s.ready_ms {
        outln!(
            "{}\t{mode}\texpires_ms={}\trequested_ms={}\tready_ms={}",
            s.id,
            s.expires_ms,
            ready.saturating_sub(s.delay_ms),
            ready
        )?;
    } else {
        outln!(
            "{}\t{mode}\texpires_ms={}\tawaiting request",
            s.id,
            s.expires_ms
        )?;
    }
    Ok(())
}

fn print_issued(issued: &Issued) -> anyhow::Result<()> {
    eprintln!("Share ID: {}", issued.id);
    outln!("{}", issued.link.expose_secret())?;
    Ok(())
}

fn secret(ctx: &mut Context, prompt: &str) -> anyhow::Result<SecretString> {
    Ok(SecretString::from(
        ctx.input
            .secret(prompt)?
            .context("missing share input")?
            .into_boxed_str(),
    ))
}

fn hours(hours: u32) -> Duration {
    Duration::from_secs(u64::from(hours) * 3600)
}
