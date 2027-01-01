//! Error code of a failed command (`docs/product/error-codes.md`): step from the command, or
//! `UNLOCK` when the error came out of an unlock; cause from the core error in the chain.

use std::fmt;

use rs_pass_diagnostics::{Cause, Code, Component, Step};

use crate::commands::{Command, Usage};

/// Context marking an error of an unlock (`unlock: wrong password or Secret Key`); found by
/// `downcast_ref` through any later context.
#[derive(Debug)]
struct Unlocking;

impl fmt::Display for Unlocking {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("unlock")
    }
}

/// Runs an unlock; an error it returns is of step `UNLOCK` wherever it ends up.
pub(crate) fn unlocking<T>(unlock: impl FnOnce() -> anyhow::Result<T>) -> anyhow::Result<T> {
    unlock().map_err(|e| e.context(Unlocking))
}

pub(crate) fn step(command: &Command) -> Option<Step> {
    match command {
        Command::Init(_) => Some(Step::Init),
        Command::Add(_) => Some(Step::Add),
        Command::Get(_) | Command::WifiQr(_) => Some(Step::Get),
        Command::List(_) => Some(Step::List),
        Command::Search(_) => Some(Step::Search),
        Command::Edit(_) | Command::Attachment(_) => Some(Step::Edit),
        Command::Duplicate(_) => Some(Step::Duplicate),
        Command::Rm(_) => Some(Step::Remove),
        Command::Restore(_) => Some(Step::Restore),
        Command::Purge(_) => Some(Step::Purge),
        Command::History(_) => Some(Step::History),
        Command::Health(_) => Some(Step::Health),
        Command::Generate(_) => Some(Step::Generate),
        Command::Totp(_) | Command::Hotp(_) => Some(Step::Totp),
        Command::Unlock(_) => Some(Step::Unlock),
        Command::Sync(_) => Some(Step::Sync),
        Command::Import(_) => Some(Step::Import),
        Command::Export(_) => Some(Step::Export),
        Command::Backup(_) => Some(Step::Backup),
        Command::Settings(_) | Command::HardwareKey(_) => Some(Step::Settings),
        Command::Secrets(_) => Some(Step::Secrets),
        Command::Read(_) => Some(Step::Read),
        Command::SshAgent(_) => Some(Step::SshAgent),
        Command::Vault(_) | Command::Share(_) => Some(Step::Vault),
        Command::Account(_) => Some(Step::Account),
        Command::Service(_) => Some(Step::Service),
        Command::Connect(_) => Some(Step::Connect),
        Command::Agent(_) => Some(Step::Agent),
        Command::Lock => Some(Step::Lock),
        Command::Completions(_) => Some(Step::Completions),
        Command::Man => Some(Step::Man),
        Command::Debug(_) => Some(Step::Debug),
        Command::Mcp(_) => Some(Step::Mcp),
        Command::ClearClipboard(_) | Command::SessionAgent(_) => None,
    }
}

/// `None` without a step and for usage errors. Cause `APP`: the CLI's own check refused, the
/// message says which.
pub(crate) fn code(step: Option<Step>, error: &anyhow::Error) -> Option<Code> {
    if error.is::<Usage>() {
        return None;
    }
    let step = if error.downcast_ref::<Unlocking>().is_some() {
        Step::Unlock
    } else {
        step?
    };
    let cause = Cause::of(error.as_ref()).unwrap_or_else(|| {
        if error.is::<rs_pass_vault::yubikey::Error>() {
            Cause::new("YUBIKEY")
        } else {
            Cause::new("APP")
        }
    });
    Some(Code {
        component: Component::Cli,
        step,
        cause,
    })
}

/// A failure inside a successful batch; log only its code, never the displayed context.
pub(crate) fn warning(step: Step, error: &(dyn std::error::Error + 'static)) -> Code {
    let code = Code {
        component: Component::Cli,
        step,
        cause: Cause::of(error).unwrap_or(Cause::new("APP")),
    };
    tracing::warn!(%code, "batch step failed");
    code
}
