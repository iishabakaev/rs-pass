//! `rs-pass service read` / `exec-env`: fields with a service account token, no local vault
//! (`docs/tech/machine-secrets.md` § Machine API). Token and lookup rules shared with `connect`.

pub(crate) mod resolve;
mod rotate;

use std::collections::HashMap;
use std::path::PathBuf;
use std::process::Command;

use anyhow::Context as _;
use clap::{Args, Subcommand};
use rs_pass_model::VaultId;
use rs_pass_vault::{ServiceAccount, Vault};
use secrecy::{ExposeSecret as _, SecretString};
use tempfile::TempDir;
use zeroize::Zeroizing;

use super::Usage;
use super::get::field_value;
use super::reference_log::{self, Source, Stage};
use super::secrets::exit_like;

pub(super) const TOKEN_ENV: &str = "RS_PASS_SERVICE_TOKEN";

#[derive(Debug, Clone, Args)]
pub(crate) struct TokenArgs {
    /// File holding the service account token (`rsst1-…`). Default: env `RS_PASS_SERVICE_TOKEN`.
    #[arg(long, global = true)]
    pub(super) token_file: Option<PathBuf>,
}

impl TokenArgs {
    pub(crate) fn account(&self) -> anyhow::Result<ServiceAccount> {
        let text =
            match &self.token_file {
                Some(path) => Zeroizing::new(
                    std::fs::read_to_string(path)
                        .with_context(|| format!("cannot read {}", path.display()))?,
                ),
                None => Zeroizing::new(std::env::var(TOKEN_ENV).map_err(|_| {
                    Usage(format!("no token: pass --token-file or set {TOKEN_ENV}"))
                })?),
            };
        ServiceAccount::parse(&text).context("invalid service account token")
    }
}

#[derive(Debug, Subcommand)]
pub(crate) enum ServiceCommand {
    /// Decrypt repository secret files with this account's key; inline values work offline.
    Secrets(super::secrets::service::ServiceSecretsArgs),
    /// Rotate a target credential and persist its replacement to the relay.
    Rotate(rotate::RotateArgs),
    /// Print fields by reference `rs-pass://<vault id or prefix>/<item>/<field>`, one line
    /// each; each vault is synced once.
    Read {
        /// `rs-pass://<vault id or prefix>/<item id or exact title>/<field>`; several allowed.
        #[arg(required = true)]
        references: Vec<String>,
        /// Print `{reference: value}`.
        #[arg(long)]
        json: bool,
        #[command(flatten)]
        token: TokenArgs,
    },
    /// Run a command with fields as environment variables; each vault is synced once.
    ExecEnv {
        /// `NAME=rs-pass://<vault>/<item>/<field>`: variable for the command; repeatable.
        #[arg(long = "env", value_name = "NAME=REFERENCE", required = true)]
        env: Vec<String>,
        #[command(flatten)]
        token: TokenArgs,
        /// Command and its arguments, after `--`.
        #[arg(last = true, required = true)]
        command: Vec<String>,
    },
}

pub(crate) fn run(command: &ServiceCommand) -> anyhow::Result<()> {
    match command {
        ServiceCommand::Secrets(args) => super::secrets::service::run(args),
        ServiceCommand::Rotate(args) => rotate::run(args),
        ServiceCommand::Read {
            references,
            json,
            token,
        } => read(references, *json, token),
        ServiceCommand::ExecEnv {
            env,
            token,
            command,
        } => exec_env(env, token, command),
    }
}

fn read(references: &[String], json: bool, token: &TokenArgs) -> anyhow::Result<()> {
    let values = Reader::new(token)?.values(references)?;
    if json {
        let map: serde_json::Map<String, serde_json::Value> = references
            .iter()
            .zip(&values)
            .map(|(reference, value)| (reference.clone(), value.expose_secret().into()))
            .collect();
        return crate::view::json(&map);
    }
    for value in &values {
        outln!("{}", value.expose_secret())?;
    }
    Ok(())
}

fn exec_env(env: &[String], token: &TokenArgs, command: &[String]) -> anyhow::Result<()> {
    let (names, references): (Vec<&str>, Vec<String>) = env
        .iter()
        .map(|pair| {
            pair.split_once('=')
                .filter(|(name, _)| !name.is_empty() && !name.contains('\0'))
                .map(|(name, reference)| (name, reference.to_owned()))
                .ok_or_else(|| Usage(format!("--env expects NAME=REFERENCE, got {pair:?}")))
        })
        .collect::<Result<_, _>>()?;
    let values = Reader::new(token)?.values(&references)?;
    let (program, args) = command.split_first().context("no command")?;
    let mut child = Command::new(program);
    child.args(args).env_remove(TOKEN_ENV);
    for (name, value) in names.iter().zip(&values) {
        child.env(name, value.expose_secret());
    }
    exit_like(
        child
            .status()
            .with_context(|| format!("cannot run {program}"))?,
    )
}

/// Throwaway caches of the token's vaults, each opened (pulled) at most once per process.
pub(super) struct Reader {
    pub(super) account: ServiceAccount,
    /// Dropped (closed) before `state` is removed.
    open: HashMap<VaultId, Vault>,
    state: Option<TempDir>,
}

impl Reader {
    pub(super) fn new(token: &TokenArgs) -> anyhow::Result<Self> {
        Ok(Self::from_account(token.account()?))
    }

    pub(super) fn from_account(account: ServiceAccount) -> Self {
        Self {
            account,
            state: None,
            open: HashMap::new(),
        }
    }

    /// Value of every reference, in order; references are checked before any sync.
    pub(super) fn values(&mut self, references: &[String]) -> anyhow::Result<Vec<SecretString>> {
        reference_log::run(Source::Service, Stage::Resolve, || {
            let parsed = reference_log::run(Source::Service, Stage::Validate, || {
                references
                    .iter()
                    .map(|text| {
                        let (vault, item, field) = resolve::reference(text)?;
                        let id =
                            resolve::vault(self.account.vaults(), &vault).with_context(|| {
                                format!("the token lists no single vault matching {vault:?}")
                            })?;
                        Ok((id, item, field))
                    })
                    .collect::<anyhow::Result<Vec<_>>>()
            })?;
            parsed
                .iter()
                .map(|(id, item, field)| self.value(*id, item, field))
                .collect()
        })
    }

    fn value(&mut self, id: VaultId, item: &str, field: &str) -> anyhow::Result<SecretString> {
        let vault = match self.open.entry(id) {
            std::collections::hash_map::Entry::Occupied(open) => open.into_mut(),
            std::collections::hash_map::Entry::Vacant(slot) => {
                let vault = reference_log::run(Source::Service, Stage::Open, || {
                    if self.state.is_none() {
                        self.state = Some(
                            tempfile::Builder::new()
                                .prefix("rs-pass-service-")
                                .tempdir()
                                .context("cannot create temp dir")?,
                        );
                    }
                    let state = self
                        .state
                        .as_ref()
                        .context("missing service cache directory")?;
                    self.account.open(id, state.path()).map_err(Into::into)
                })?;
                slot.insert(vault)
            }
        };
        reference_log::run(Source::Service, Stage::Lookup, || {
            let found = resolve::item(vault, item)?.with_context(|| format!("no item {item:?}"))?;
            field_value(&found, field)
        })
    }
}
