//! Error codes `COMPONENT-STEP-CAUSE` (`docs/product/error-codes.md`): where a failure happened,
//! in which user-visible step, and why. Every token is ASCII uppercase or digits; the code never
//! holds a value of the user's.

use std::fmt;

/// The program that failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Component {
    /// `rs-pass` command line.
    Cli,
    /// Desktop app (macOS, Windows, Linux).
    Desktop,
    /// iOS and Android app (same shell as the desktop app).
    Mobile,
    /// Browser native messaging host.
    Host,
    /// Self-hosted sync server.
    Server,
}

impl Component {
    #[must_use]
    pub const fn token(self) -> &'static str {
        match self {
            Self::Cli => "CLI",
            Self::Desktop => "DESK",
            Self::Mobile => "MOB",
            Self::Host => "HOST",
            Self::Server => "SRV",
        }
    }
}

/// What the user was doing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Step {
    Unlock,
    Sync,
    Import,
    Export,
    Init,
    Add,
    Get,
    List,
    Search,
    Edit,
    Duplicate,
    Remove,
    Restore,
    Purge,
    History,
    Health,
    Generate,
    Totp,
    Backup,
    Settings,
    Secrets,
    Read,
    SshAgent,
    Vault,
    Account,
    Service,
    Connect,
    Agent,
    Lock,
    Completions,
    Man,
    Debug,
    Mcp,
    Config,
    Serve,
    Healthcheck,
}

impl Step {
    #[must_use]
    pub const fn token(self) -> &'static str {
        match self {
            Self::Unlock => "UNLOCK",
            Self::Sync => "SYNC",
            Self::Import => "IMPORT",
            Self::Export => "EXPORT",
            Self::Init => "INIT",
            Self::Add => "ADD",
            Self::Get => "GET",
            Self::List => "LIST",
            Self::Search => "SEARCH",
            Self::Edit => "EDIT",
            Self::Duplicate => "DUPLICATE",
            Self::Remove => "REMOVE",
            Self::Restore => "RESTORE",
            Self::Purge => "PURGE",
            Self::History => "HISTORY",
            Self::Health => "HEALTH",
            Self::Generate => "GENERATE",
            Self::Totp => "TOTP",
            Self::Backup => "BACKUP",
            Self::Settings => "SETTINGS",
            Self::Secrets => "SECRETS",
            Self::Read => "READ",
            Self::SshAgent => "SSH",
            Self::Vault => "VAULT",
            Self::Account => "ACCOUNT",
            Self::Service => "SERVICE",
            Self::Connect => "CONNECT",
            Self::Agent => "AGENT",
            Self::Lock => "LOCK",
            Self::Completions => "COMPLETIONS",
            Self::Man => "MAN",
            Self::Debug => "DEBUG",
            Self::Mcp => "MCP",
            Self::Config => "CONFIG",
            Self::Serve => "SERVE",
            Self::Healthcheck => "HEALTHCHECK",
        }
    }
}

/// Why: the part that refused (`VAULT`, `SYNC`, `IO`, `KC`, …) and a short reason or OS status.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Cause {
    source: &'static str,
    detail: Option<Detail>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Detail {
    Name(&'static str),
    /// OS status, HTTP status, `SQLite` code: shown without sign (`KC-25308`).
    Status(i64),
}

impl Cause {
    /// The part only, when it gives no finer reason.
    #[must_use]
    pub const fn new(source: &'static str) -> Self {
        Self {
            source,
            detail: None,
        }
    }

    #[must_use]
    pub const fn named(source: &'static str, reason: &'static str) -> Self {
        Self {
            source,
            detail: Some(Detail::Name(reason)),
        }
    }

    #[must_use]
    pub const fn status(source: &'static str, status: i64) -> Self {
        Self {
            source,
            detail: Some(Detail::Status(status)),
        }
    }
}

impl fmt::Display for Cause {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.source)?;
        match self.detail {
            Some(Detail::Name(name)) => write!(f, "-{name}"),
            Some(Detail::Status(status)) => write!(f, "-{}", status.unsigned_abs()),
            None => Ok(()),
        }
    }
}

/// `COMPONENT-STEP-CAUSE`, e.g. `CLI-UNLOCK-VAULT-PASSWORD`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Code {
    pub component: Component,
    pub step: Step,
    pub cause: Cause,
}

impl fmt::Display for Code {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{}-{}-{}",
            self.component.token(),
            self.step.token(),
            self.cause
        )
    }
}
