mod account;
mod add;
mod agent;
mod attachment;
mod backup;
mod completions;
mod connect;
mod debug;
mod duplicate;
mod edit;
mod export;
mod generate;
pub(crate) mod get;
mod hardware_key;
mod health;
mod history;
mod hotp;
mod import;
mod init;
mod list;
pub(crate) mod mcp;
mod p2p;
mod reference_log;
mod secrets;
mod service;
mod settings;
mod snapshot;
mod ssh_agent;
mod sync;
mod totp;
pub(crate) mod trash;
mod unlock;
mod vault;
mod wifi;

use std::time::{SystemTime, UNIX_EPOCH};

use clap::Subcommand;
use rs_pass_model::Timestamp;

use crate::session::Context;

#[derive(Debug, Subcommand)]
pub(crate) enum Command {
    /// Create a vault and print the Emergency Kit.
    Init(init::InitArgs),
    /// Add an item.
    Add(add::AddArgs),
    /// Show an item (secrets masked) or print one field.
    Get(get::GetArgs),
    /// List items.
    List(list::ListArgs),
    /// Fuzzy search titles, usernames, URLs, tags.
    Search(list::SearchArgs),
    /// Change fields of an item.
    Edit(edit::EditArgs),
    /// Copy an item in its vault ("Copy of …"; no history, no passkeys); prints the new id.
    Duplicate(duplicate::DuplicateArgs),
    /// Move an item to trash.
    Rm(trash::ItemArg),
    /// Take an item out of trash.
    Restore(trash::ItemArg),
    /// Delete a trashed item and its history for good.
    Purge(trash::PurgeArgs),
    /// Show earlier versions of an item, or restore one.
    History(history::HistoryArgs),
    /// Weak, reused, old and breached passwords, missing 2FA, plain-HTTP logins, cards to
    /// renew.
    Health(health::HealthArgs),
    /// Generate a password or passphrase.
    Generate(generate::GenerateArgs),
    /// Print the current one-time code of an item or `otpauth://` URI.
    Totp(totp::TotpArgs),
    /// Store, list, save or remove the files attached to an item.
    Attachment(attachment::AttachmentArgs),
    /// Save a scannable Wi-Fi join QR in a new SVG file.
    WifiQr(wifi::WifiQrArgs),
    /// Consume a stored HOTP code or transfer the right to generate it.
    Hotp(hotp::HotpArgs),
    /// Import items from another password manager or an rs-pass export.
    Import(import::ImportArgs),
    /// Export all items outside trash (encrypted native, or plaintext CSV / CXF).
    Export(export::ExportArgs),
    /// Copy the vault file (`create`) or put a copy back (`restore`).
    #[command(subcommand)]
    Backup(backup::BackupCommand),
    /// Show or change vault settings.
    #[command(subcommand)]
    Settings(settings::SettingsCommand),
    /// Encrypted config files in repos (sops / ansible-vault replacement).
    #[command(subcommand)]
    Secrets(secrets::SecretsCommand),
    /// Print one field by reference `rs-pass://<vault>/<item>/<field>` (scripts, sops).
    Read(secrets::ReadArgs),
    /// Serve `ssh_key` items to OpenSSH; asks before every signature.
    SshAgent(ssh_agent::SshAgentArgs),
    /// Sync through a shared folder, a sync server or peer-to-peer; `sync` alone = `sync now`.
    Sync(sync::SyncArgs),
    /// Vaults of this account, their members, service accounts and access audit.
    #[command(subcommand)]
    Vault(vault::VaultCommand),
    /// Issue, receive or revoke encrypted snapshot shares.
    #[command(subcommand)]
    Share(snapshot::ShareCommand),
    /// This account: member key for invites, Secret Key change.
    #[command(subcommand)]
    Account(account::AccountCommand),
    /// Service account token commands (CI, scripts). No local vault: global options are
    /// refused.
    #[command(subcommand)]
    Service(service::ServiceCommand),
    /// Serve a service account's vaults over HTTPS (HTTP only on loopback).
    /// No local vault: global options are refused.
    Connect(connect::ConnectArgs),
    /// Refresh service-account secrets into private files or a supervised command's
    /// environment (Unix). No local vault: global options are refused.
    Agent(agent::AgentArgs),
    /// Start an unlock session: prints `RS_PASS_SESSION=…` for `eval "$(rs-pass unlock)"`;
    /// commands in that shell stop asking the master password until `lock` or the timeout.
    Unlock(unlock::UnlockArgs),
    /// Manage the selected vault's local hardware key enrollment.
    #[command(subcommand)]
    HardwareKey(hardware_key::HardwareKeyCommand),
    /// End the unlock session.
    Lock,
    /// Print the shell completion script (`rs-pass completions zsh > ~/.zfunc/_rs-pass`).
    Completions(completions::CompletionsArgs),
    /// Print the man page (roff): `rs-pass man | man -l -`.
    Man,
    /// Diagnostics for a bug report: `debug report [--output <file>]`.
    #[command(subcommand)]
    Debug(debug::DebugCommand),
    /// Clears the clipboard later, started by `get --copy`.
    #[command(name = "__clear-clipboard", hide = true)]
    ClearClipboard(crate::clipboard::ClearArgs),
    /// Serve AI agents over the Model Context Protocol (stdio) through the desktop app
    /// or an explicitly enabled CLI unlock session.
    /// Global options are refused.
    Mcp(mcp::Args),
    /// Unlock session agent, started by `unlock`.
    #[command(hide = true)]
    SessionAgent(unlock::AgentArgs),
}

/// Runs a command that needs no local vault; `None` for any other command. `globals_given`:
/// a global option was typed, which `service` and `connect` refuse instead of ignoring.
pub(crate) fn run_machine(command: &Command, globals_given: bool) -> Option<anyhow::Result<()>> {
    match command {
        Command::Service(_) | Command::Connect(_) | Command::Agent(_) | Command::Mcp(_)
            if globals_given =>
        {
            Some(Err(Usage(
                "--vault, --password-stdin, --no-keystore, --secret-key-file, --yubikey and \
                 --accept-rollback do not apply to `service`, `connect`, `agent` and `mcp`"
                    .into(),
            )
            .into()))
        }
        Command::Mcp(args) => Some(mcp::run(args)),
        Command::Service(command) => Some(service::run(command)),
        Command::Connect(args) => Some(connect::run(args)),
        Command::Agent(args) => Some(agent::run(args)),
        Command::Lock => {
            unlock::lock();
            Some(Ok(()))
        }
        Command::SessionAgent(args) => Some(unlock::agent(args)),
        Command::Completions(args) => Some(completions::completions(args)),
        Command::Man => Some(completions::man()),
        Command::ClearClipboard(args) => Some(crate::clipboard::clear_later(args)),
        _ => None,
    }
}

pub(crate) fn run(ctx: &mut Context, command: Command) -> anyhow::Result<()> {
    match command {
        Command::Init(args) => init::run(ctx, &args),
        Command::Add(args) => add::run(ctx, args),
        Command::Attachment(args) => attachment::run(ctx, args),
        Command::WifiQr(args) => wifi::run(ctx, &args),
        Command::Get(args) => get::run(ctx, &args),
        Command::List(args) => list::list(ctx, &args),
        Command::Search(args) => list::search(ctx, &args),
        Command::Edit(args) => edit::run(ctx, args),
        Command::Duplicate(args) => duplicate::run(ctx, &args),
        Command::Rm(args) => trash::remove(ctx, &args),
        Command::Restore(args) => trash::restore(ctx, &args),
        Command::Purge(args) => trash::purge(ctx, &args),
        Command::History(args) => history::run(ctx, &args),
        Command::Health(args) => health::run(ctx, &args),
        Command::Generate(args) => generate::run(&args),
        Command::Totp(args) => totp::run(ctx, &args),
        Command::Hotp(args) => hotp::run(ctx, &args),
        Command::Import(args) => import::run(ctx, &args),
        Command::Export(args) => export::run(ctx, &args),
        Command::Backup(command) => backup::run(ctx, &command),
        Command::Settings(command) => settings::run(ctx, command),
        Command::Sync(args) => sync::run(ctx, args),
        Command::Vault(command) => vault::run(ctx, command),
        Command::Share(command) => snapshot::run(ctx, command),
        Command::Account(command) => account::run(ctx, &command),
        Command::SshAgent(args) => ssh_agent::run(ctx, &args),
        Command::Secrets(command) => secrets::run(ctx, command),
        Command::Read(args) => secrets::read(ctx, &args),
        Command::Service(command) => service::run(&command),
        Command::Connect(args) => connect::run(&args),
        Command::Agent(args) => agent::run(&args),
        Command::Mcp(args) => mcp::run(&args),
        Command::Unlock(args) => unlock::unlock(ctx, &args),
        Command::HardwareKey(command) => hardware_key::run(ctx, &command),
        Command::Lock => {
            unlock::lock();
            Ok(())
        }
        Command::SessionAgent(args) => unlock::agent(&args),
        Command::Completions(args) => completions::completions(&args),
        Command::Man => completions::man(),
        Command::Debug(command) => debug::run(ctx, &command),
        Command::ClearClipboard(args) => crate::clipboard::clear_later(&args),
    }
}

/// Misuse the parser cannot catch; exits with code 2.
#[derive(Debug, thiserror::Error)]
#[error("{0}")]
pub(crate) struct Usage(pub String);

/// `--json` of a command without other arguments.
#[derive(Debug, Clone, Copy, clap::Args)]
pub(crate) struct JsonArg {
    /// JSON (`docs/product/cli.md` § Output).
    #[arg(long)]
    pub(crate) json: bool,
}

pub(crate) fn now() -> anyhow::Result<Timestamp> {
    let ms = SystemTime::now().duration_since(UNIX_EPOCH)?.as_millis();
    Ok(Timestamp(i64::try_from(ms)?))
}
