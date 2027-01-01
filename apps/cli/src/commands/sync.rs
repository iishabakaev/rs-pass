use std::fs;
use std::path::PathBuf;

use anyhow::{Context as _, bail};
use clap::{Args, Subcommand};
use rs_pass_crypto::SecretKey;
use rs_pass_model::{Timestamp, VaultId};
use rs_pass_vault::{SyncMethod, SyncReport, Vault};
use secrecy::SecretString;
use serde::Serialize;

use crate::commands::{JsonArg, Usage};
use crate::session::Context;

mod account;
mod report;
pub(super) use report::{first_exchange, report_recovery};

const ATTACH_HINT: &str = "run `rs-pass sync attach <folder>`, `--server <url>` or `--p2p`";

#[derive(Debug, Args)]
pub(crate) struct SyncArgs {
    /// `sync --all` = `sync now --all`.
    #[arg(long)]
    all: bool,
    #[command(subcommand)]
    command: Option<SyncCommand>,
}

/// `--all` of `now`.
#[derive(Debug, Args)]
struct NowArgs {
    /// Every vault of the account that syncs (`--vault` plus the account's vaults in the
    /// data dir), one master password.
    #[arg(long)]
    all: bool,
}

#[derive(Debug, Args)]
struct StatusArgs {
    /// Every vault of the account (`--vault` plus the account's vaults in the data dir).
    #[arg(long)]
    all: bool,
    /// JSON (`docs/product/cli.md` § Output).
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Subcommand)]
enum SyncCommand {
    /// Use a shared folder (iCloud Drive, Syncthing, Dropbox) or a sync server for this
    /// vault, then sync. One per vault.
    Attach(AttachArgs),
    /// Set up this device from a shared folder or a sync server: new local vault at
    /// --vault, then sync.
    Join(JoinArgs),
    /// Push own changes and pull other devices' (default).
    Now(NowArgs),
    /// Publish an authenticated checkpoint for new devices (vault owners).
    Compact,
    /// Reclaim this device's acknowledged checkpoint prefix.
    Prune,
    /// Stop syncing through the attached folder or server (nothing there is deleted unless
    /// asked), to attach another one. Run on every device that moves.
    Detach {
        /// Disconnect only this method (folder, server or p2p).
        #[arg(long, conflicts_with = "delete_from_server")]
        transport: Option<SyncMethod>,
        /// Also delete the vault and all its data from the attached server (owners; members
        /// can no longer sync it there).
        #[arg(long)]
        delete_from_server: bool,
        /// Skip the confirmation of --delete-from-server (required with --password-stdin).
        #[arg(long, requires = "delete_from_server")]
        yes: bool,
    },
    /// Attached folder or server, vault id, devices.
    Status(StatusArgs),
    /// Print the full server URL, including any private route. Use a private terminal.
    ServerUrl,
    /// Read storage and device usage from the attached sync server, without syncing.
    Usage(JsonArg),
    /// Devices of this vault.
    Devices(JsonArg),
    /// Revoke a device (id or unique id prefix): its later changes are refused everywhere.
    /// It keeps its local copy and the keys it already has.
    Revoke {
        /// Device id or unique id prefix (`sync devices`).
        device: String,
    },
    /// Peer-to-peer sync with this vault's other devices: serve, pair, join, address book.
    #[command(subcommand)]
    P2p(super::p2p::P2pCommand),
}

#[derive(Args)]
struct AttachArgs {
    /// Shared folder.
    #[arg(required_unless_present_any = ["server", "p2p"], conflicts_with_all = ["server", "p2p"])]
    folder: Option<PathBuf>,
    /// Sync server URL (`https://…`; `docs/product/server.md`).
    #[arg(long, conflicts_with = "p2p")]
    server: Option<String>,
    /// Sync directly with this vault's other devices (`sync p2p`).
    #[arg(long)]
    p2p: bool,
    /// P2P relay: a self-hosted `iroh-relay` URL, or `n0` for the public relays.
    #[arg(long, requires = "p2p")]
    relay: Option<String>,
    /// P2P: find peers on the local network.
    #[arg(long, requires = "p2p")]
    mdns: bool,
    /// Token for servers that require one before storing a new vault (visible in the
    /// process list; prefer the env var).
    #[arg(
        long,
        env = "RS_PASS_REGISTRATION_TOKEN",
        hide_env_values = true,
        requires = "server"
    )]
    registration_token: Option<String>,
    /// Every vault of the account that syncs nowhere yet, through this folder (one
    /// subfolder each), server or P2P settings.
    #[arg(long)]
    all: bool,
}

impl std::fmt::Debug for AttachArgs {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("AttachArgs(..)")
    }
}

#[derive(Args)]
struct JoinArgs {
    /// Shared folder (or one vault directory inside it).
    #[arg(required_unless_present = "server", conflicts_with = "server")]
    folder: Option<PathBuf>,
    /// Sync server URL.
    #[arg(long, requires = "vault_id")]
    server: Option<String>,
    /// Vault id on the server (`rs-pass sync status` on an attached device).
    #[arg(long, requires = "server")]
    vault_id: Option<VaultId>,
    /// Every vault in the folder this account may open, into the data dir.
    #[arg(long)]
    all: bool,
}

impl std::fmt::Debug for JoinArgs {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("JoinArgs(..)")
    }
}

pub(crate) fn run(ctx: &mut Context, args: SyncArgs) -> anyhow::Result<()> {
    let command = args
        .command
        .unwrap_or(SyncCommand::Now(NowArgs { all: false }));
    let all = args.all
        || match &command {
            SyncCommand::Now(a) => a.all,
            SyncCommand::Status(a) => a.all,
            SyncCommand::Attach(a) => a.all,
            SyncCommand::Join(a) => a.all,
            _ => false,
        };
    if all {
        return run_all(ctx, command);
    }
    match command {
        SyncCommand::Attach(args) => attach(ctx, &args),
        SyncCommand::Join(args) => join(ctx, &args),
        SyncCommand::Now(_) => now(ctx),
        SyncCommand::Compact => {
            ctx.unlock()?.compact_sync().map_err(|error| match error {
                rs_pass_vault::Error::NotOwner => {
                    anyhow::anyhow!("only vault owners can publish checkpoints")
                }
                other => other.into(),
            })?;
            outln!("Sync checkpoint published.")?;
            Ok(())
        }
        SyncCommand::Prune => {
            if ctx.unlock()?.reclaim_sync()? {
                outln!("Sync log prefix reclaimed.")?;
            } else {
                outln!("Sync log is already compacted or too short to reclaim.")?;
            }
            Ok(())
        }
        SyncCommand::Status(args) => status(ctx, args.json),
        SyncCommand::ServerUrl => {
            let address = ctx
                .unlock()?
                .sync_server()?
                .context("no sync server attached")?;
            let address = zeroize::Zeroizing::new(address);
            outln!("{}", address.as_str())?;
            Ok(())
        }
        SyncCommand::Usage(args) => usage(ctx, args.json),
        SyncCommand::P2p(command) => super::p2p::run(ctx, command),
        SyncCommand::Detach {
            transport,
            delete_from_server,
            yes,
        } => detach(ctx, transport, delete_from_server, yes),
        SyncCommand::Devices(args) => devices(&ctx.unlock()?, args.json),
        SyncCommand::Revoke { device } => revoke(ctx, &device),
    }
}

/// `--all`: every vault of the account.
fn run_all(ctx: &mut Context, command: SyncCommand) -> anyhow::Result<()> {
    match command {
        SyncCommand::Now(_) => account::now(ctx),
        SyncCommand::Status(args) => account::status(ctx, args.json),
        SyncCommand::Attach(args) => account::attach(ctx, &args),
        SyncCommand::Join(args) => account::join(ctx, &args),
        _ => Err(Usage(
            "--all works with `sync now`, `sync status`, `sync attach` and `sync join`".into(),
        )
        .into()),
    }
}

fn now(ctx: &mut Context) -> anyhow::Result<()> {
    let mut vault = ctx.unlock()?;
    if vault.sync_recovering()? {
        let pending = vault.restore_pending()?;
        let result = vault.sync_now();
        return report_recovery(&vault, &pending, result, std::io::stdout().lock());
    }
    let report = vault.sync_now().map_err(|e| match e {
        rs_pass_vault::Error::NotAttached => anyhow::anyhow!("{e}; {ATTACH_HINT}"),
        e => e.into(),
    })?;
    synced(&mut vault, &report)?;
    if !report.transport_errors.is_empty() {
        bail!(
            "{} sync method(s) did not finish",
            report.transport_errors.len()
        );
    }
    Ok(())
}

fn status(ctx: &mut Context, json: bool) -> anyhow::Result<()> {
    let vault = ctx.unlock()?;
    if json {
        return crate::view::json(&Status::of(&vault)?);
    }
    outln!("vault {}", vault.id())?;
    print_status(&vault)
}

fn usage(ctx: &mut Context, json: bool) -> anyhow::Result<()> {
    let request = ctx
        .unlock()?
        .sync_server_transport()?
        .context("server usage requires an attached sync server")?;
    let usage = request.usage()?;
    if json {
        return crate::view::json(&usage.map(|usage| {
            serde_json::json!({
                "stored_bytes": usage.stored_bytes,
                "quota_bytes": usage.quota_bytes,
                "device_count": usage.device_count,
                "device_limit": usage.device_limit,
            })
        }));
    }
    if let Some(usage) = usage {
        outln!("stored_bytes {}", usage.stored_bytes)?;
        outln!("quota_bytes {}", usage.quota_bytes)?;
        outln!("device_count {}", usage.device_count)?;
        outln!("device_limit {}", usage.device_limit)?;
    } else {
        outln!("server usage unavailable")?;
    }
    Ok(())
}

fn detach(
    ctx: &mut Context,
    transport: Option<SyncMethod>,
    delete_from_server: bool,
    yes: bool,
) -> anyhow::Result<()> {
    let mut vault = ctx.unlock()?;
    if delete_from_server {
        let server = vault.sync_server_label()?.unwrap_or_default();
        ctx.input.confirm_or_yes(
            yes,
            "sync detach --delete-from-server",
            &format!(
                "Delete vault {:?} ({}) from {server} for every member?",
                vault.name()?,
                vault.id()
            ),
        )?;
        vault.delete_from_server()?;
        eprintln!("deleted from the server and detached; local copies stay");
    } else if let Some(method) = transport {
        vault.sync_detach_method(method)?;
        eprintln!("disconnected {}", method.name());
    } else {
        vault.sync_detach()?;
        eprintln!("detached; attach a folder or server to sync again");
    }
    Ok(())
}

fn revoke(ctx: &mut Context, device: &str) -> anyhow::Result<()> {
    let mut vault = ctx.unlock()?;
    let matches: Vec<_> = vault
        .devices()?
        .into_iter()
        .filter(|d| d.id.to_string().starts_with(device.trim()))
        .collect();
    let [target] = matches.as_slice() else {
        bail!(
            "{} devices match {device:?}; see `rs-pass sync devices`",
            matches.len()
        );
    };
    vault.revoke_device(target.id)?;
    // Stored before the sync: a sync that fails publishes it next time.
    eprintln!(
        "revoked {}; vault keys rotated. If the device may be compromised (unlocked, or \
         your master password and Secret Key may be known), also run `rs-pass account \
         rekey`; until then it can join again.",
        target.id
    );
    let report = vault.sync_now()?;
    synced(&mut vault, &report)?;
    Ok(())
}

fn attach(ctx: &mut Context, args: &AttachArgs) -> anyhow::Result<()> {
    let mut vault = ctx.unlock()?;
    attach_vault(&mut vault, args)?;
    if !args.p2p {
        let report = vault.sync_now()?;
        synced(&mut vault, &report)?;
    }
    Ok(())
}

/// Attaches `vault` as `args` say and prints the hint for other devices (stderr). P2P does
/// not sync here: peers are rarely reachable at once.
fn attach_vault(vault: &mut Vault, args: &AttachArgs) -> anyhow::Result<()> {
    if args.p2p {
        let settings = rs_pass_vault::P2pSettings {
            relay: args.relay.clone(),
            mdns: args.mdns,
        };
        vault.sync_attach_p2p(&settings)?;
        eprintln!("P2P on; new devices: `rs-pass sync p2p pair` here, `sync p2p join` there");
    } else if let Some(server) = &args.server {
        let token = args.registration_token.clone().map(SecretString::from);
        vault.sync_attach_server(server, token)?;
        eprintln!(
            "other devices: rs-pass sync join {}",
            server_args(&Vault::server_label(server), vault.id())
        );
    } else if let Some(folder) = &args.folder {
        fs::create_dir_all(folder)
            .with_context(|| format!("cannot create {}", folder.display()))?;
        vault.sync_attach(folder)?;
    }
    Ok(())
}

/// Where a vault syncs.
#[derive(Debug, Clone, Serialize)]
#[serde(tag = "kind", rename_all = "lowercase")]
enum Transport {
    Folder { folder: PathBuf },
    Server { server: String },
    P2p,
}

impl std::fmt::Display for Transport {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Folder { folder } => write!(f, "folder {}", folder.display()),
            Self::Server { server } => write!(f, "server {server}"),
            Self::P2p => f.write_str("p2p"),
        }
    }
}

fn transports(vault: &Vault) -> anyhow::Result<Vec<Transport>> {
    let mut entries = Vec::new();
    entries.extend(
        vault
            .sync_folder()?
            .map(|folder| Transport::Folder { folder }),
    );
    entries.extend(
        vault
            .sync_server_label()?
            .map(|server| Transport::Server { server }),
    );
    entries.extend(vault.sync_p2p()?.map(|_| Transport::P2p));
    Ok(entries)
}

pub(super) fn server_args(label: &str, id: VaultId) -> String {
    let address = if label.ends_with("/…") {
        "<full-server-url>"
    } else {
        label
    };
    format!("--server {address} --vault-id {id}")
}

/// `sync status --json`.
#[derive(Debug, Serialize)]
struct Status {
    vault: String,
    name: String,
    transport: Option<Transport>,
    transports: Vec<Transport>,
    devices: usize,
}

impl Status {
    fn of(vault: &Vault) -> anyhow::Result<Self> {
        let transports = transports(vault)?;
        Ok(Self {
            vault: vault.id().to_string(),
            name: vault.name()?,
            transport: transports.first().cloned(),
            transports,
            devices: vault.devices()?.len(),
        })
    }
}

fn print_status(vault: &Vault) -> anyhow::Result<()> {
    let entries = transports(vault)?;
    if entries.is_empty() {
        outln!("not attached; {ATTACH_HINT}")?;
    }
    for entry in entries {
        outln!("{entry}")?;
    }
    outln!("devices {}", vault.devices()?.len())?;
    Ok(())
}

fn join(ctx: &mut Context, args: &JoinArgs) -> anyhow::Result<()> {
    let (vault, report) = join_new(ctx, |path, password, key| {
        match (&args.server, args.vault_id, &args.folder) {
            (Some(server), Some(id), _) => {
                Vault::join_server_with_report(server, id, path, password, key)
            }
            (_, _, Some(folder)) => Vault::join_with_report(folder, path, password, key),
            _ => Err(rs_pass_vault::Error::FolderVaults(0)),
        }
    })?;
    eprintln!(
        "joined vault {} as a new device; {} items",
        vault.id(),
        vault.list(rs_pass_vault::Scope::All)?.len()
    );
    first_exchange(&vault, &report)
}

/// This device's first vault at `--vault` through `open`, with the master password and
/// Secret Key asked here; the key is stored.
fn join_new(
    ctx: &mut Context,
    open: impl FnOnce(
        &std::path::Path,
        &SecretString,
        &SecretKey,
    ) -> rs_pass_vault::Result<(Vault, SyncReport)>,
) -> anyhow::Result<(Vault, SyncReport)> {
    if ctx.path.exists() {
        bail!("vault already exists: {}", ctx.path.display());
    }
    let password = ctx.password("Master password")?;
    let secret_key = ctx.asked_secret_key()?;
    if let Some(dir) = ctx.path.parent().filter(|d| !d.as_os_str().is_empty()) {
        fs::create_dir_all(dir).with_context(|| format!("cannot create {}", dir.display()))?;
    }
    let (vault, report) = open(&ctx.path, &password, &secret_key)?;
    ctx.remember_key(vault.id(), &secret_key);
    Ok((vault, report))
}

/// After a successful round: report, then purge expired trash if the round reached the other
/// side (only then are the other devices' restores merged).
pub(super) fn synced(vault: &mut Vault, report: &SyncReport) -> std::io::Result<()> {
    report::print_report(vault, report, std::io::stdout().lock())?;
    if !report::incomplete(report) {
        super::trash::purge_expired(vault);
    }
    Ok(())
}

/// `sync devices --json`.
#[derive(Debug, Serialize)]
struct DeviceOut {
    id: String,
    current: bool,
    revoked: bool,
    name: Option<String>,
    platform: Option<String>,
    added_ms: i64,
    last_seen_ms: Option<i64>,
}

fn date(t: Timestamp) -> String {
    crate::view::date(t.0)
}

fn devices(vault: &Vault, json: bool) -> anyhow::Result<()> {
    if json {
        let out: Vec<DeviceOut> = vault
            .devices()?
            .into_iter()
            .map(|d| DeviceOut {
                id: d.id.to_string(),
                current: d.current,
                revoked: d.revoked,
                name: d.name,
                platform: d.platform,
                added_ms: d.added.0,
                last_seen_ms: d.last_seen.map(|t| t.0),
            })
            .collect();
        return crate::view::json(&out);
    }
    for d in vault.devices()? {
        let marker = if d.current {
            "*"
        } else if d.revoked {
            "x"
        } else {
            " "
        };
        let label = d.name.or(d.platform).unwrap_or_default();
        let seen = d.last_seen.map_or_else(|| "never".to_owned(), date);
        outln!(
            "{marker} {}  {}  added {}  last seen {seen}",
            d.id,
            crate::view::pad(&label, 10),
            date(d.added)
        )?;
    }
    Ok(())
}
