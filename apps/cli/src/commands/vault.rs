//! `rs-pass vault`: the account's vaults and their members (`docs/tech/sharing.md`).

use std::path::{Path, PathBuf};

use anyhow::{Context as _, bail};
use clap::{Args, Subcommand, ValueEnum};
use rs_pass_model::VaultId;
use rs_pass_vault::{MemberKey, Role, Vault};

use crate::commands::JsonArg;
use crate::session::{Context, NO_HOME};

mod activity_travel;
mod admin;
mod listing;

#[derive(Debug, Subcommand)]
pub(crate) enum VaultCommand {
    /// Vaults in the data dir: `*` = the one --vault selects, id, name.
    List(JsonArg),
    /// Human activity on this installation (vault owners).
    Activity(JsonArg),
    /// Hide or recover selected vaults on this installation.
    #[command(subcommand)]
    Travel(activity_travel::TravelCommand),
    /// New vault of this account (same master password and Secret Key), in the data dir.
    Create {
        /// Local name, unique in the data dir.
        #[arg(long)]
        name: String,
    },
    /// Change the local name of the --vault vault (not synced).
    Rename {
        /// New local name, unique in the data dir.
        name: String,
    },
    /// Delete the --vault vault from this device (not the personal one); its sync folder,
    /// server and other devices keep it.
    Delete {
        /// Skip the confirmation (required with --password-stdin).
        #[arg(long)]
        yes: bool,
    },
    /// Invite a member (their `rs-pass account key`) after comparing safety numbers.
    Share(ShareArgs),
    /// Members of the --vault vault: role, safety number.
    Members(JsonArg),
    /// Change a member's role (member = safety number or its first digits).
    SetRole {
        /// Safety number or its first digits (`vault members`).
        member: String,
        /// New role.
        role: RoleArg,
    },
    /// Remove a member: their later changes are refused, vault keys rotate.
    RemoveMember {
        /// Safety number or its first digits (`vault members`).
        member: String,
        /// Skip the confirmation (required with --password-stdin).
        #[arg(long)]
        yes: bool,
    },
    /// Leave a vault shared with you; the local copy stays.
    Leave,
    /// Join a vault shared with you, from a folder, server or P2P; uses this account (--vault).
    Join(JoinArgs),
    /// Service accounts (machines) of the --vault vault.
    #[command(subcommand)]
    ServiceAccount(ServiceCommand),
    /// Prepare a vault-owner approval for the server admin panel.
    Admin(admin::Args),
    /// Reads of the --vault vault recorded by the sync server (owners): who, when, IP, items.
    Audit {
        /// Since this date (`2026-10-01`) or RFC 3339 time; default: last 7 days.
        #[arg(long)]
        since: Option<String>,
        /// At most this many reads.
        #[arg(long, default_value_t = 500)]
        limit: u32,
        /// JSON (`docs/product/cli.md` § Output).
        #[arg(long)]
        json: bool,
    },
    /// Replace the --vault vault with a new one holding its items and members (they join
    /// again); the old one is detached and read-only. For a vault frozen by two rekeys at once.
    Recreate(RecreateArgs),
    /// Move an item with its history from --vault to another vault of this account.
    Move {
        /// Item id, page URL, title or unique search match.
        item: String,
        /// Target vault: name or id prefix (`vault list`), or path.
        #[arg(long)]
        to: String,
    },
}

#[derive(Debug, Subcommand)]
pub(crate) enum ServiceCommand {
    /// New service account member (server-attached vault, owners only); prints its token
    /// once on stdout, or writes it to `--token-file` (0600, must not exist).
    Create {
        /// Name, kept on this device only.
        #[arg(long)]
        name: String,
        /// Role in the vault.
        #[arg(long, value_enum, default_value = "viewer")]
        role: RoleArg,
        /// Write the token to this new file (0600) instead of stdout.
        #[arg(long)]
        token_file: Option<PathBuf>,
    },
    /// Service accounts created on this device.
    List(JsonArg),
    /// Remove one by name: its device is refused and the vault keys rotate.
    Remove {
        /// Name given at `create` (`service-account list`).
        name: String,
    },
    /// Add an existing service account (its token file) to the --vault vault; writes the
    /// updated token (now listing this vault too) to `--out`.
    Add {
        /// The service account's current token.
        #[arg(long)]
        token_file: PathBuf,
        /// Role in the --vault vault.
        #[arg(long, value_enum, default_value = "viewer")]
        role: RoleArg,
        /// New file (0600) for the updated token.
        #[arg(long)]
        out: PathBuf,
    },
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub(crate) enum RoleArg {
    Owner,
    Editor,
    Viewer,
}

impl From<RoleArg> for Role {
    fn from(r: RoleArg) -> Self {
        match r {
            RoleArg::Owner => Self::Owner,
            RoleArg::Editor => Self::Editor,
            RoleArg::Viewer => Self::Viewer,
        }
    }
}

#[derive(Args)]
pub(crate) struct ShareArgs {
    /// Member key `rsmk1-…`.
    #[arg(long, required_unless_present = "email", conflicts_with = "email")]
    member: Option<String>,
    /// Look up this exact email on the selected vault's configured account directory.
    #[arg(long)]
    email: Option<String>,
    /// Role in the vault.
    #[arg(long, value_enum, default_value = "editor")]
    role: RoleArg,
    /// Safety number as the member read it to you (scripts; otherwise asked).
    #[arg(long)]
    safety_number: Option<String>,
}

impl std::fmt::Debug for ShareArgs {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ShareArgs(..)")
    }
}

#[derive(Args)]
pub(crate) struct RecreateArgs {
    /// Shared folder for the new vault (a folder holds one vault). Default: the old vault's
    /// server, if any.
    #[arg(long, conflicts_with = "server")]
    folder: Option<PathBuf>,
    /// Sync server URL for the new vault.
    #[arg(long)]
    server: Option<String>,
    /// Token for servers that require one before storing a new vault.
    #[arg(long, env = "RS_PASS_REGISTRATION_TOKEN", hide_env_values = true)]
    registration_token: Option<String>,
    /// Skip the confirmation (required with --password-stdin).
    #[arg(long)]
    yes: bool,
}

impl std::fmt::Debug for RecreateArgs {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("RecreateArgs(..)")
    }
}

#[derive(Args)]
pub(crate) struct JoinArgs {
    /// Shared folder.
    #[arg(required_unless_present_any = ["server", "p2p"], conflicts_with_all = ["server", "p2p"])]
    folder: Option<PathBuf>,
    /// Sync server URL.
    #[arg(long, requires = "vault_id")]
    server: Option<String>,
    /// Join through a Direct invitation or an offer for an already invited member.
    #[arg(long, conflicts_with_all = ["folder", "server", "vault_id"])]
    p2p: bool,
    /// Vault id on the server (from the owner's `vault share` output).
    #[arg(long, requires = "server")]
    vault_id: Option<VaultId>,
    /// Local name.
    #[arg(long)]
    name: Option<String>,
}

impl std::fmt::Debug for JoinArgs {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("JoinArgs(..)")
    }
}

pub(crate) fn run(ctx: &mut Context, command: VaultCommand) -> anyhow::Result<()> {
    let dir = rs_pass_vault::default_data_dir().context(NO_HOME)?;
    match command {
        VaultCommand::List(out) => listing::vaults(&dir, &ctx.path, out.json),
        VaultCommand::Activity(out) => activity_travel::activity(&ctx.unlock()?, out.json),
        VaultCommand::Travel(command) => activity_travel::travel(ctx, &dir, command),
        VaultCommand::Create { name } => create(ctx, &dir, &name),
        VaultCommand::Rename { name } => {
            ensure_unique_name(&dir, &name, Some(Vault::peek_id(&ctx.path)?))?;
            Ok(ctx.unlock()?.set_name(&name)?)
        }
        VaultCommand::Delete { yes } => delete(ctx, &dir, yes),
        VaultCommand::Share(args) => share(ctx, &args),
        VaultCommand::Members(out) => listing::members(&ctx.unlock()?, out.json),
        VaultCommand::SetRole { member, role } => {
            let mut vault = ctx.unlock_fresh()?;
            let who = find_member(&vault, &member)?;
            vault.set_member_role(who, role.into())?;
            sync_if_attached(&mut vault)
        }
        VaultCommand::RemoveMember { member, yes } => remove_member(ctx, &member, yes),
        VaultCommand::Leave => {
            let mut vault = ctx.unlock()?;
            // Push pending changes first: nothing after the leave is accepted.
            sync_if_attached(&mut vault)?;
            vault.leave()?;
            sync_if_attached(&mut vault)
        }
        VaultCommand::Join(args) => join(ctx, &dir, &args),
        VaultCommand::Recreate(args) => recreate(ctx, &dir, args),
        VaultCommand::Move { item, to } => move_item(ctx, &dir, &item, &to),
        VaultCommand::ServiceAccount(command) => service(ctx, command),
        VaultCommand::Admin(args) => admin::prepare(ctx, &args),
        VaultCommand::Audit { since, limit, json } => {
            let after = listing::since_ms(since.as_deref())?;
            listing::audit(&ctx.unlock()?, after, limit, json)
        }
    }
}

fn create(ctx: &mut Context, dir: &Path, name: &str) -> anyhow::Result<()> {
    ensure_unique_name(dir, name, None)?;
    let (account, kek, secret_key) = ctx.unlock_account()?;
    let vault = account.create_vault(&kek, dir, name)?;
    ctx.remember_key(vault.id(), &secret_key);
    outln!("{}", vault.id())?;
    eprintln!("created vault {name:?}; use it with --vault {name:?}");
    Ok(())
}

fn delete(ctx: &mut Context, dir: &Path, yes: bool) -> anyhow::Result<()> {
    let file = Vault::peek(&ctx.path)?;
    if file.path == dir.join("vault.rspass") {
        bail!("the personal vault cannot be deleted");
    }
    let name = file.name;
    ctx.input.confirm_or_yes(
        yes,
        "vault delete",
        &format!(
            "Delete {name:?} from this device? Its sync folder, server and other devices keep \
             it; changes not synced yet are lost."
        ),
    )?;
    let vault = ctx.unlock_fresh()?;
    ctx.delete(vault, dir)?;
    eprintln!("deleted {name:?} from this device");
    Ok(())
}

fn remove_member(ctx: &mut Context, member: &str, yes: bool) -> anyhow::Result<()> {
    let mut vault = ctx.unlock_fresh()?;
    let who = find_member(&vault, member)?;
    let number = vault
        .members()?
        .into_iter()
        .find(|m| m.key.user_id == who)
        .map(|m| m.key.safety_number())
        .unwrap_or_default();
    ctx.input.confirm_or_yes(
        yes,
        "vault remove-member",
        &format!(
            "Remove member {number} from vault {:?} ({})?",
            vault.name()?,
            vault.id()
        ),
    )?;
    vault.remove_member(who)?;
    sync_if_attached(&mut vault)?;
    eprintln!(
        "removed; vault keys rotated. They keep what already synced: change passwords \
         they could see."
    );
    Ok(())
}

/// Local names stay unique in the data dir (case-insensitive), so `--vault <name>` is never
/// ambiguous; `except` = the vault being renamed.
fn ensure_unique_name(dir: &Path, name: &str, except: Option<VaultId>) -> anyhow::Result<()> {
    let name = name.trim();
    let taken = rs_pass_vault::vaults_in(dir)?
        .into_iter()
        .find(|v| Some(v.id) != except && v.name.eq_ignore_ascii_case(name));
    if let Some(v) = taken {
        bail!(
            "a vault named {:?} already exists ({}); pick another name",
            v.name,
            v.id
        );
    }
    Ok(())
}

fn role_name(role: Role) -> &'static str {
    match role {
        Role::Owner => "owner",
        Role::Editor => "editor",
        Role::Viewer => "viewer",
    }
}

/// Member by safety number or a prefix of it (spaces ignored).
fn find_member(vault: &Vault, query: &str) -> anyhow::Result<[u8; 16]> {
    let digits = |s: &str| s.chars().filter(char::is_ascii_digit).collect::<String>();
    let query = digits(query);
    let matches: Vec<_> = vault
        .members()?
        .into_iter()
        .filter(|m| !query.is_empty() && digits(&m.key.safety_number()).starts_with(&query))
        .collect();
    let [one] = matches.as_slice() else {
        bail!(
            "{} members match; see `rs-pass vault members`",
            matches.len()
        );
    };
    Ok(one.key.user_id)
}

fn share(ctx: &mut Context, args: &ShareArgs) -> anyhow::Result<()> {
    let (member, unlocked) = if let Some(email) = &args.email {
        let vault = ctx.unlock_fresh()?;
        (lookup_member(&vault, email)?, Some(vault))
    } else {
        let text = args
            .member
            .as_deref()
            .context("provide a member key or an email")?;
        (MemberKey::parse(text).context("member key")?, None)
    };
    let number = member.safety_number();
    let confirmed = match &args.safety_number {
        Some(given) => {
            let digits = |s: &str| s.chars().filter(char::is_ascii_digit).collect::<String>();
            digits(given) == digits(&number)
        }
        None => ctx.input.confirm(&format!(
            "Safety number {number}: does it match what the member sees in `rs-pass account key`?"
        ))?,
    };
    if !confirmed {
        bail!("safety number not confirmed; nothing shared");
    }
    let mut vault = match unlocked {
        Some(vault) => vault,
        None => ctx.unlock_fresh()?,
    };
    vault.share(member, args.role.into())?;
    sync_if_attached(&mut vault)?;
    if vault.sync_p2p()?.is_some() {
        eprintln!("shared; run `rs-pass sync p2p pair --member` on this device");
        eprintln!("the member runs: rs-pass vault join --p2p, then pastes that offer");
        return Ok(());
    }
    let place = match (vault.sync_folder()?, vault.sync_server_label()?) {
        (Some(folder), _) => format!("{}", folder.display()),
        (None, Some(server)) => super::sync::server_args(&server, vault.id()),
        (None, None) => "<folder or --server …> (attach this vault first)".to_owned(),
    };
    eprintln!("shared; the member runs: rs-pass vault join {place}");
    Ok(())
}

fn lookup_member(vault: &Vault, email: &str) -> anyhow::Result<MemberKey> {
    use rs_pass_vault::AccountLookup;

    let directory = vault
        .account_directory_transport()?
        .context("no sync server configured")?;
    match directory.lookup_account(email)? {
        AccountLookup::Found(member) => Ok(*member),
        AccountLookup::Unsupported => bail!("the configured server has no account directory"),
        AccountLookup::NotFound => bail!("no discoverable account matches this email"),
    }
}

fn recreate(ctx: &mut Context, dir: &std::path::Path, args: RecreateArgs) -> anyhow::Result<()> {
    let (mut old, kek, secret_key) = ctx.unlock_account()?;
    let server = args.server.or(old.sync_server()?);
    if args.folder.is_none() && server.is_none() && old.sync_folder()?.is_some() {
        bail!("a sync folder holds one vault: pass --folder <new folder> for the new vault");
    }
    ctx.input.confirm_or_yes(
        args.yes,
        "vault recreate",
        &format!(
            "Replace vault {:?} ({}) with a new one? The old one stops syncing and turns read-only",
            old.name()?,
            old.id()
        ),
    )?;
    let recreated = old.recreate(&kek, dir)?;
    let mut vault = recreated.vault;
    ctx.remember_key(vault.id(), &secret_key);
    match (&args.folder, &server) {
        (Some(folder), _) => vault.sync_attach(folder)?,
        (None, Some(server)) => {
            let token = args.registration_token.map(secrecy::SecretString::from);
            vault.sync_attach_server(server, token)?;
        }
        (None, None) => {}
    }
    sync_if_attached(&mut vault)?;
    outln!("{}", vault.id())?;
    eprintln!(
        "recreated with {} item(s); the old vault is read-only and no longer syncs",
        recreated.items
    );
    for (key, role) in &recreated.members {
        eprintln!("invited {:<6}  {}", role_name(*role), key.safety_number());
    }
    if !recreated.members.is_empty() {
        let place = match (vault.sync_folder()?, vault.sync_server_label()?) {
            (Some(folder), _) => format!("{}", folder.display()),
            (None, Some(server)) => super::sync::server_args(&server, vault.id()),
            (None, None) => "<folder or --server …> (attach the new vault first)".to_owned(),
        };
        eprintln!("members run: rs-pass vault join {place}");
    }
    Ok(())
}

fn sync_if_attached(vault: &mut Vault) -> anyhow::Result<()> {
    if vault.sync_folder()?.is_some() || vault.sync_server()?.is_some() {
        vault.sync_now()?;
    }
    Ok(())
}

fn join(ctx: &mut Context, dir: &std::path::Path, args: &JoinArgs) -> anyhow::Result<()> {
    if args.p2p {
        return join_direct(ctx, dir, args.name.as_deref());
    }
    let (account, kek, secret_key) = ctx.unlock_account()?;
    let (mut vault, report) = match (&args.server, args.vault_id, &args.folder) {
        (Some(server), Some(id), _) => {
            let path = rs_pass_vault::vault_path_in(dir, id);
            account.join_shared_server_with_report(&kek, server, id, &path)?
        }
        (_, _, Some(folder)) => {
            let id = rs_pass_vault::folder_vault_id(folder)?;
            let path = rs_pass_vault::vault_path_in(dir, id);
            account.join_shared_with_report(&kek, folder, &path)?
        }
        _ => bail!("pass a folder, or --server with --vault-id"),
    };
    if let Some(name) = &args.name {
        vault.set_name(name)?;
    }
    ctx.remember_key(vault.id(), &secret_key);
    eprintln!(
        "joined vault {} ({} items); use it with --vault {}",
        vault.id(),
        vault.list(rs_pass_vault::Scope::All)?.len(),
        vault.name()?
    );
    super::sync::first_exchange(&vault, &report)
}

fn join_direct(ctx: &mut Context, dir: &Path, name: Option<&str>) -> anyhow::Result<()> {
    if let Some(name) = name {
        ensure_unique_name(dir, name, None)?;
        let name = name.trim();
        if name.is_empty() || name.chars().count() > 64 {
            bail!("vault name must contain 1–64 characters");
        }
    }
    let vault = super::p2p::join_member(ctx, dir, name)?;
    eprintln!(
        "joined vault {} ({} items); use it with --vault {}",
        vault.id(),
        vault.list(rs_pass_vault::Scope::All)?.len(),
        vault.name()?
    );
    Ok(())
}

fn move_item(ctx: &mut Context, dir: &std::path::Path, item: &str, to: &str) -> anyhow::Result<()> {
    let target_path = match rs_pass_vault::find_vault_in(dir, to)? {
        Some(v) => v.path,
        None if Path::new(to).is_file() => PathBuf::from(to),
        None => bail!("no vault {to:?} (`rs-pass vault list`)"),
    };
    crate::session::require_v1(&target_path)?;
    let mut source = ctx.unlock()?;
    let id = crate::lookup::resolve(&source, item, rs_pass_vault::Scope::All)?;
    // Same account: the KEK of this session opens it, no second Argon2id run.
    let mut target = Vault::unlock_with_key(&target_path, source.kek())
        .context("target must be a vault of the same account")?;
    let moved = source.move_item(id, &mut target)?;
    sync_if_attached(&mut source)?;
    sync_if_attached(&mut target)?;
    outln!("{moved}")?;
    eprintln!("moved to {}", target.name()?);
    Ok(())
}

fn write_token(path: &std::path::Path, token: &str) -> anyhow::Result<()> {
    let line = zeroize::Zeroizing::new(format!("{token}\n"));
    crate::secret_file::create(path, line.as_bytes())?;
    Ok(())
}

fn service(ctx: &mut Context, command: ServiceCommand) -> anyhow::Result<()> {
    // Handing out vault access always takes the master password.
    let mut vault = if matches!(
        command,
        ServiceCommand::Create { .. } | ServiceCommand::Add { .. }
    ) {
        ctx.unlock_fresh()?
    } else {
        ctx.unlock()?
    };
    match command {
        ServiceCommand::Create {
            name,
            role,
            token_file,
        } => create_service(&mut vault, &name, role.into(), token_file.as_deref()),
        ServiceCommand::List(out) => listing::service_accounts(&vault, out.json),
        ServiceCommand::Remove { name } => {
            let found = vault
                .service_accounts()?
                .into_iter()
                .find(|(_, n)| *n == name)
                .map(|(u, _)| u)
                .with_context(|| format!("no service account {name:?} created here"))?;
            vault.remove_member(found)?;
            sync_if_attached(&mut vault)
        }
        ServiceCommand::Add {
            token_file,
            role,
            out,
        } => add_service(&mut vault, &token_file, role.into(), &out),
    }
}

fn create_service(
    vault: &mut Vault,
    name: &str,
    role: Role,
    token_file: Option<&Path>,
) -> anyhow::Result<()> {
    let token = vault.create_service_account(name, role)?;
    sync_if_attached(vault)?;
    match token_file {
        Some(path) => {
            write_token(path, &token)?;
            eprintln!("token written to {}", path.display());
        }
        None => outln!("{}", token.as_str())?,
    }
    eprintln!(
        "Shown once: whoever holds the token reads this vault (role {}).",
        role_name(role)
    );
    Ok(())
}

fn add_service(vault: &mut Vault, token_file: &Path, role: Role, out: &Path) -> anyhow::Result<()> {
    let text = zeroize::Zeroizing::new(
        std::fs::read_to_string(token_file)
            .with_context(|| format!("cannot read {}", token_file.display()))?,
    );
    let account = rs_pass_vault::ServiceAccount::parse(&text)?;
    let name = account
        .name()
        .unwrap_or_else(|| "service account".to_owned());
    let token = vault.add_service_account(account, &name, role)?;
    sync_if_attached(vault)?;
    write_token(out, &token)?;
    eprintln!("added; new token in {}", out.display());
    Ok(())
}
