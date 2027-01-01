//! Browser extension bridge protocol: `docs/tech/browser-extension.md`.
//!
//! Extension ↔ native host: native messaging frames ([`read_native`], [`write_native`]).
//! Native host ↔ desktop: local socket frames ([`read_frame`], [`write_frame`]), opened by a
//! key-file handshake ([`accept_handshake`], [`client_handshake`]). `rs-pass mcp` connects the
//! same way as [`Browser::Agent`] (`docs/tech/ai-agents.md`).

mod agent;
mod connection_log;
mod diagnostics;
mod frame;
mod handshake;
#[cfg(feature = "manifests")]
mod host_manifest;
mod key;
mod login;
mod message;
mod pair_token;
#[cfg(feature = "socket")]
mod socket;

pub use agent::{
    AgentCreated, AgentFilled, AgentItem, AgentSearchResult, AgentValues, BrowserFillStatus,
    BrowserFrame, RunInput, SafariFillTicket, env_name_allowed,
};
pub use diagnostics::{
    DiagnosticCode, DiagnosticEntry, DiagnosticEvent, DiagnosticMethod, DiagnosticSnapshot,
    MAX_DIAGNOSTIC_ENTRIES,
};
pub use frame::{MAX_FRAME, read_frame, read_native, write_frame, write_native};
pub use handshake::{Browser, Handshake, Peer, accept_handshake, client_handshake};
#[cfg(feature = "manifests")]
pub use host_manifest::{BrowserFamily, HOST_BINARY, HostManifests};
pub use key::{BridgeKey, key_path};
pub use login::{LoginAction, LoginCheck, LoginSaved, Password, VaultChoice};
pub use message::{
    Call, CopyField, Credentials, CustomHotp, CustomHotpSource, ErrorBody, ErrorCode, Event,
    EventKind, GenerateParams, Generated, Match, Outcome, PairResult, PasskeyAccount,
    PasskeyListResult, PasskeyResult, Request, Response, SearchResult, Status, SuggestResult,
    Suggestion, SyncSummary,
};
pub use pair_token::PairToken;
#[cfg(feature = "socket")]
pub use socket::{Listener, Stream, connect, listen, socket_path};

/// Protocol version sent in the handshake and in `status`.
pub const PROTOCOL_VERSION: u32 = 2;
/// Native messaging host name (host manifest `name`).
pub const HOST_NAME: &str = "dev.rs_pass.bridge";
/// Chrome-family extension id, fixed by the public `key` in the extension manifest.
pub const CHROME_EXTENSION_ID: &str = "fcigchdmohjcocmmffjanhfknpfdfeib";
/// Firefox extension id (`browser_specific_settings.gecko.id`).
pub const FIREFOX_EXTENSION_ID: &str = "rs-pass@rs-pass.dev";

/// Bridge errors. Never carry message contents.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("bridge I/O: {0}")]
    Io(#[from] std::io::Error),
    #[error("frame of {0} bytes exceeds the 1 MiB limit")]
    FrameTooLarge(usize),
    #[error("stream closed inside a frame")]
    Truncated,
    /// Only the category: `serde_json` messages can quote offending values.
    #[error("malformed message ({0:?})")]
    Json(serde_json::error::Category),
    #[error("bridge key file is not 32 bytes")]
    InvalidKey,
    #[error("random number generator failed")]
    Rng,
    #[error("unexpected handshake message")]
    UnexpectedHandshake,
    #[error("protocol version {0} not supported")]
    UnsupportedVersion(u32),
    #[error("handshake proof rejected")]
    BadProof,
    #[error("desktop rejected the handshake")]
    Rejected,
}

impl From<serde_json::Error> for Error {
    fn from(e: serde_json::Error) -> Self {
        Self::Json(e.classify())
    }
}

pub type Result<T, E = Error> = std::result::Result<T, E>;
