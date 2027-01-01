//! Bounded extension diagnostics; fields accept only versions, timestamps and fixed tokens.

use serde::{Deserialize, Serialize};

/// Maximum events in one installation's latest diagnostic snapshot.
pub const MAX_DIAGNOSTIC_ENTRIES: usize = 100;
const MAX_SAFE_INTEGER: u64 = 9_007_199_254_740_991;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DiagnosticSnapshot {
    pub version: String,
    pub entries: Vec<DiagnosticEntry>,
}

impl DiagnosticSnapshot {
    /// Checks manifest version, bounded event count and allowed event combinations.
    #[must_use]
    pub fn is_valid(&self) -> bool {
        if self.version.len() > 23 {
            return false;
        }
        let components: Vec<_> = self.version.split('.').collect();
        (1..=4).contains(&components.len())
            && components.iter().all(|part| {
                !part.is_empty()
                    && part.len() <= 5
                    && part.bytes().all(|b| b.is_ascii_digit())
                    && part.parse::<u16>().is_ok()
            })
            && self.entries.len() <= MAX_DIAGNOSTIC_ENTRIES
            && self.entries.iter().all(DiagnosticEntry::is_valid)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DiagnosticEntry {
    pub at: u64,
    pub event: DiagnosticEvent,
    pub method: Option<DiagnosticMethod>,
    pub code: DiagnosticCode,
}

impl DiagnosticEntry {
    /// Stable public code, computed from validated protocol tokens without changing the wire format.
    /// Locked and unpaired responses describe session state rather than operational failures.
    #[must_use]
    pub fn diagnostic_code(&self) -> Option<String> {
        if !self.is_valid() {
            return None;
        }
        let cause = self.code.cause()?;
        let step = self.method.map_or("CONNECT", DiagnosticMethod::step);
        Some(format!("EXT-{step}-{cause}"))
    }

    fn is_valid(&self) -> bool {
        (1..=MAX_SAFE_INTEGER).contains(&self.at)
            && match self.event {
                DiagnosticEvent::RequestFailed => self.method.is_some(),
                DiagnosticEvent::Disconnected => {
                    self.method.is_none()
                        && matches!(
                            self.code,
                            DiagnosticCode::HostMissing | DiagnosticCode::DesktopNotRunning
                        )
                }
            }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DiagnosticEvent {
    RequestFailed,
    Disconnected,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DiagnosticMethod {
    Status,
    Pair,
    Suggest,
    Search,
    Fill,
    BrowserFillClaim,
    BrowserFillDone,
    SafariFillPoll,
    SafariFillClaim,
    SafariFillDone,
    Copy,
    ConsumeHotp,
    ConsumeCustomHotp,
    OpenApp,
    Sync,
    Generate,
    PasskeyList,
    PasskeyCreate,
    PasskeyGet,
    LoginCheck,
    LoginSave,
}

impl DiagnosticMethod {
    const fn step(self) -> &'static str {
        match self {
            Self::Status | Self::OpenApp => "CONNECT",
            Self::Pair => "PAIR",
            Self::Suggest => "SUGGEST",
            Self::Search => "SEARCH",
            Self::Fill
            | Self::BrowserFillClaim
            | Self::BrowserFillDone
            | Self::SafariFillPoll
            | Self::SafariFillClaim
            | Self::SafariFillDone => "FILL",
            Self::Copy | Self::ConsumeHotp | Self::ConsumeCustomHotp => "COPY",
            Self::Sync => "SYNC",
            Self::Generate => "GENERATE",
            Self::PasskeyList => "PASSKEYLIST",
            Self::PasskeyCreate => "PASSKEYCREATE",
            Self::PasskeyGet => "PASSKEYGET",
            Self::LoginCheck => "LOGINCHECK",
            Self::LoginSave => "LOGINSAVE",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DiagnosticCode {
    NotPaired,
    PairingDenied,
    Locked,
    NotFound,
    UrlMismatch,
    InvalidRequest,
    DesktopNotRunning,
    ReauthRequired,
    PasskeyExists,
    ReadOnly,
    Internal,
    HostMissing,
    Timeout,
    NoTab,
    Forbidden,
    AgentsOff,
    Denied,
    VaultNotAllowed,
    Ambiguous,
}

impl DiagnosticCode {
    const fn cause(self) -> Option<&'static str> {
        Some(match self {
            Self::NotPaired
            | Self::Locked
            | Self::AgentsOff
            | Self::Denied
            | Self::VaultNotAllowed
            | Self::Ambiguous => return None,
            Self::PairingDenied => "BRIDGE-PAIRING",
            Self::NotFound => "VAULT-NOTFOUND",
            Self::UrlMismatch => "VAULT-URL",
            Self::InvalidRequest => "BRIDGE-INVALID",
            Self::DesktopNotRunning => "BRIDGE-OFFLINE",
            Self::ReauthRequired => "BRIDGE-REAUTH",
            Self::PasskeyExists => "PASSKEY-EXISTS",
            Self::ReadOnly => "VAULT-READONLY",
            Self::Internal => "APP",
            Self::HostMissing => "HOST-MISSING",
            Self::Timeout => "BRIDGE-TIMEOUT",
            Self::NoTab => "TAB-MISSING",
            Self::Forbidden => "BRIDGE-FORBIDDEN",
        })
    }
}

#[cfg(test)]
mod tests;
