//! Service-token key ring for repository files; vault references use the machine reader.

use std::cell::RefCell;

use clap::{Args, Subcommand};
use rs_pass_crypto::{DataKey, UserPublicKey};
use rs_pass_devsecrets::{Error, KeyRing, Result};
use rs_pass_model::VaultId;
#[cfg(any(unix, windows))]
use rs_pass_vault::ServiceAccount;
use secrecy::ExposeSecret as _;
use zeroize::Zeroizing;

use crate::commands::service::{Reader, TokenArgs};
use crate::input::Input;

use super::{FileArgs, Output, emit, exec_env, exec_file, exit_like, format_of, read_input};

#[derive(Debug, Args)]
pub(crate) struct ServiceSecretsArgs {
    #[command(flatten)]
    token: TokenArgs,
    #[command(subcommand)]
    command: ServiceSecretsCommand,
}

#[derive(Debug, Subcommand)]
enum ServiceSecretsCommand {
    /// Print the public recipient key, without contacting the server.
    Pubkey,
    /// Decrypt inline values offline; leave references unless --resolve is set.
    Decrypt {
        #[command(flatten)]
        file: FileArgs,
        #[command(flatten)]
        out: Output,
        /// Resolve references using the token's server and vaults.
        #[arg(long)]
        resolve: bool,
    },
    /// Run a command with the file's top-level values; resolves vault references.
    ExecEnv {
        #[command(flatten)]
        file: FileArgs,
        /// Command and its arguments, after `--`.
        #[arg(last = true, required = true)]
        command: Vec<String>,
    },
    /// Run with a private plaintext file (or Unix FIFO); resolves vault references.
    ExecFile {
        #[command(flatten)]
        file: FileArgs,
        /// Stream once through a named pipe instead of a regular file (Unix only).
        #[arg(long)]
        fifo: bool,
        /// Command and its arguments, after `--`; `{}` = the temporary path.
        #[arg(last = true, required = true)]
        command: Vec<String>,
    },
}

pub(crate) fn run(args: &ServiceSecretsArgs) -> anyhow::Result<()> {
    let ring = ServiceRing {
        reader: RefCell::new(Reader::new(&args.token)?),
        budget: None,
    };
    let input = &mut Input::new(false);
    match &args.command {
        ServiceSecretsCommand::Pubkey => {
            outln!(
                "{}",
                ring.reader.borrow().account.member_key()?.public.to_text()
            )?;
            Ok(())
        }
        ServiceSecretsCommand::Decrypt { file, out, resolve } => {
            let source = read_input(input, &file.file)?;
            let plain = rs_pass_devsecrets::decrypt(&source, format_of(file)?, &ring, *resolve)?;
            emit(file, out, &source, &plain)
        }
        ServiceSecretsCommand::ExecEnv { file, command } => {
            let status = exec_env(input, &ring, file, command)?;
            drop(ring);
            exit_like(status)
        }
        ServiceSecretsCommand::ExecFile {
            file,
            fifo,
            command,
        } => {
            let status = exec_file(input, &ring, file, command, *fifo)?;
            drop(ring);
            exit_like(status)
        }
    }
}

pub(crate) struct ServiceRing {
    reader: RefCell<Reader>,
    budget: Option<RefCell<ReferenceBudget>>,
}

struct ReferenceBudget {
    lookups: usize,
    bytes: usize,
}

impl ServiceRing {
    #[cfg(any(unix, windows))]
    pub(crate) fn for_agent(account: ServiceAccount) -> Self {
        Self {
            reader: RefCell::new(Reader::from_account(account)),
            budget: Some(RefCell::new(ReferenceBudget {
                lookups: 4096,
                bytes: 16 * 1024 * 1024,
            })),
        }
    }
}

impl KeyRing for ServiceRing {
    fn vault_id(&self) -> Option<VaultId> {
        None
    }

    fn wrap_for_vault(&self, _: &DataKey, _: &[u8; 16]) -> Result<(VaultId, u32, Vec<u8>)> {
        Err(Error::NoRecipient)
    }

    fn unwrap_from_vault(&self, _: VaultId, _: u32, _: &[u8], _: &[u8; 16]) -> Result<DataKey> {
        Err(Error::NoRecipient)
    }

    fn user(&self) -> Option<UserPublicKey> {
        self.reader
            .borrow()
            .account
            .member_key()
            .ok()
            .map(|key| key.public)
    }

    fn open_for_user(&self, blob: &[u8], file_id: &[u8; 16]) -> Result<DataKey> {
        self.reader
            .borrow()
            .account
            .open_user_data_key(blob, file_id)
            .map_err(|_| Error::NoRecipient)
    }

    fn resolve(&self, reference: &str) -> Result<Zeroizing<String>> {
        // The file engine verifies integrity before calling this resolver.
        if let Some(budget) = &self.budget {
            let mut budget = budget.borrow_mut();
            if reference.len() > 4096 || budget.lookups == 0 {
                return Err(Error::Integrity);
            }
            budget.lookups -= 1;
        }
        let failed = || Error::Reference(reference.to_owned());
        let values = self
            .reader
            .borrow_mut()
            .values(&[reference.to_owned()])
            .map_err(|_| failed())?;
        let value = values.first().ok_or_else(failed)?;
        if let Some(budget) = &self.budget {
            let mut budget = budget.borrow_mut();
            budget.bytes = budget
                .bytes
                .checked_sub(value.expose_secret().len())
                .ok_or(Error::Integrity)?;
        }
        Ok(Zeroizing::new(value.expose_secret().to_owned()))
    }
}
