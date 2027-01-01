//! Protocol v2 messages exchanged after the handshake.

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use zeroize::Zeroizing;

use crate::PairToken;
use crate::Result;
use crate::login::Password;

/// `{"id": <u64>, "method": "<name>", "params": {…}, "token": "…"}`; methods without
/// parameters accept `params` omitted, `null` or `{}`. `token` is the extension's
/// [`PairToken`], absent before pairing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Request {
    pub id: u64,
    #[serde(flatten)]
    pub call: Call,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub token: Option<PairToken>,
}

impl<'de> Deserialize<'de> for Request {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
        #[derive(Deserialize)]
        struct Raw {
            id: u64,
            method: String,
            #[serde(default)]
            params: Value,
            #[serde(default)]
            token: Option<PairToken>,
        }
        let Raw {
            id,
            method,
            params,
            token,
        } = Raw::deserialize(d)?;
        let params = match params {
            Value::Object(map) if map.is_empty() => Value::Null,
            other => other,
        };
        let call = Value::Object(Map::from_iter([
            ("method".to_owned(), Value::String(method)),
            ("params".to_owned(), params),
        ]));
        let call = Call::deserialize(call).map_err(serde::de::Error::custom)?;
        Ok(Self { id, call, token })
    }
}

impl Request {
    /// The `id` of a request whose method or params may not parse, to address an error reply.
    #[must_use]
    pub fn peek_id(json: &[u8]) -> Option<u64> {
        #[derive(Deserialize)]
        struct Id {
            id: u64,
        }
        serde_json::from_slice::<Id>(json).ok().map(|r| r.id)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "method", content = "params", rename_all = "snake_case")]
pub enum Call {
    Status,
    Pair {
        code: String,
    },
    Suggest {
        url: String,
    },
    Search {
        query: String,
        /// Page the popup is on: results matching it carry `match`.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        url: Option<String>,
    },
    Fill {
        id: String,
        url: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        vault: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        revision: Option<String>,
        /// Popup only: add the page's site to the login first (it may not match yet).
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        add_site: bool,
    },
    Copy {
        id: String,
        field: CopyField,
    },
    /// Explicit popup action: commit a login/standalone HOTP counter, then copy; answers `null`.
    ConsumeHotp {
        id: String,
    },
    /// Separate method so older desktops cannot fall back to the built-in source.
    ConsumeCustomHotp {
        id: String,
        source: CustomHotpSource,
    },
    OpenApp,
    /// Sync every attached vault now (the popup's "Sync now"); answers [`SyncSummary`].
    Sync,
    /// New password from the desktop generator defaults; params optional.
    Generate(Option<GenerateParams>),
    PasskeyList {
        rp_id: String,
        url: String,
    },
    PasskeyCreate {
        options: Value,
        #[serde(default)]
        item_id: Option<String>,
        url: String,
    },
    PasskeyGet {
        options: Value,
        credential_id: String,
        url: String,
    },
    /// Separate calls ensure an older host cannot sign a top-level assertion for an embedded RP.
    PasskeyFrameCreate {
        options: Value,
        #[serde(default)]
        item_id: Option<String>,
        url: String,
        top_origin: String,
    },
    PasskeyFrameGet {
        options: Value,
        credential_id: String,
        url: String,
        top_origin: String,
    },
    /// After a form submit: is this username and password new or changed for `url`?
    LoginCheck {
        username: String,
        password: Password,
        url: String,
    },
    /// Save a new login (into `vault`, personal if absent) or set the password of `item_id`.
    LoginSave {
        username: String,
        password: Password,
        #[serde(default)]
        vault: Option<String>,
        #[serde(default)]
        item_id: Option<String>,
        url: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        revision: Option<String>,
        /// Explicit Save as new login from the Add site prompt.
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        save_new: bool,
        /// With `item_id` after `add_site`: add the site of `url` to that login, which holds
        /// this password already.
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        add_site: bool,
    },
    /// Latest bounded service-worker diagnostics of this paired installation; answers `null`.
    DiagnosticsPush(crate::DiagnosticSnapshot),
    /// Background-only, paired extension: claim one pending browser fill. Answers credentials.
    BrowserFillClaim {
        ticket: String,
        url: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        frame: Option<crate::BrowserFrame>,
    },
    /// The claiming extension's acknowledgement; never a model-provided payload.
    BrowserFillDone {
        ticket: String,
        status: crate::BrowserFillStatus,
    },
    /// macOS Safari has one native connection per message. Poll only for this active URL.
    SafariFillPoll {
        url: String,
    },
    SafariFillClaim {
        ticket: String,
        url: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        frame: Option<crate::BrowserFrame>,
        attempt: String,
    },
    SafariFillDone {
        ticket: String,
        attempt: String,
        status: crate::BrowserFillStatus,
    },
    /// AI agents ([`crate::Browser::Agent`] peers only): index-tier search over the vaults
    /// allowed in Settings → AI agents; answers [`crate::AgentSearchResult`].
    AgentSearch {
        query: String,
    },
    /// Fill an existing allowed login through a connected paired browser, never this peer.
    AgentFill {
        item_id: String,
        url: String,
        browser: crate::Browser,
    },
    /// Separate method: an older desktop must never ignore the frame and fill the top page.
    AgentFillFrame {
        item_id: String,
        url: String,
        browser: crate::Browser,
        frame: crate::BrowserFrame,
    },
    /// Values of `rs-pass://` references for a command the agent runs; the desktop asks the
    /// user first, showing `command`, `cwd` and each input. Answers [`crate::AgentValues`].
    AgentRun {
        command: String,
        cwd: String,
        inputs: Vec<crate::RunInput>,
    },
    /// A generated password saved into a new login, or into the login `item_id`; the desktop
    /// asks the user first. Answers [`crate::AgentCreated`].
    AgentCreate {
        #[serde(default)]
        title: Option<String>,
        #[serde(default)]
        website: Option<String>,
        #[serde(default)]
        username: Option<String>,
        #[serde(default)]
        vault: Option<String>,
        #[serde(default)]
        item_id: Option<String>,
    },
}

impl Call {
    /// Wire name of the method, for logs (params may hold secrets and URLs).
    #[must_use]
    pub fn method(&self) -> &'static str {
        match self {
            Self::Status => "status",
            Self::Pair { .. } => "pair",
            Self::Suggest { .. } => "suggest",
            Self::Search { .. } => "search",
            Self::Fill { .. } => "fill",
            Self::Copy { .. } => "copy",
            Self::ConsumeHotp { .. } => "consume_hotp",
            Self::ConsumeCustomHotp { .. } => "consume_custom_hotp",
            Self::OpenApp => "open_app",
            Self::Sync => "sync",
            Self::Generate(_) => "generate",
            Self::PasskeyList { .. } => "passkey_list",
            Self::PasskeyCreate { .. } => "passkey_create",
            Self::PasskeyGet { .. } => "passkey_get",
            Self::PasskeyFrameCreate { .. } => "passkey_frame_create",
            Self::PasskeyFrameGet { .. } => "passkey_frame_get",
            Self::LoginCheck { .. } => "login_check",
            Self::LoginSave { .. } => "login_save",
            Self::DiagnosticsPush(_) => "diagnostics_push",
            Self::BrowserFillClaim { .. } => "browser_fill_claim",
            Self::BrowserFillDone { .. } => "browser_fill_done",
            Self::SafariFillPoll { .. } => "safari_fill_poll",
            Self::SafariFillClaim { .. } => "safari_fill_claim",
            Self::SafariFillDone { .. } => "safari_fill_done",
            Self::AgentSearch { .. } => "agent_search",
            Self::AgentFill { .. } => "agent_fill",
            Self::AgentFillFrame { .. } => "agent_fill_frame",
            Self::AgentRun { .. } => "agent_run",
            Self::AgentCreate { .. } => "agent_create",
        }
    }
}

/// `generate` params. `copy`: the desktop copies the value (concealed, auto-cleared) and
/// answers `null` instead of returning it.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GenerateParams {
    #[serde(default)]
    pub copy: bool,
}

/// `generate` result without `copy`. Encode with [`Response::encode_result`].
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Generated {
    pub password: Zeroizing<String>,
}

impl std::fmt::Debug for Generated {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Generated(..)")
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CopyField {
    Username,
    Password,
    Totp,
}

/// `{"id": <same>, "result": …}` or `{"id": <same>, "error": {"code": "<code>"}}`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Response {
    pub id: u64,
    #[serde(flatten)]
    pub outcome: Outcome,
}

impl Response {
    #[must_use]
    pub fn error(id: u64, code: ErrorCode) -> Self {
        Self {
            id,
            outcome: Outcome::Error(ErrorBody { code }),
        }
    }

    /// Encodes a success response straight from `result`, without an intermediate [`Value`], into a buffer zeroized on drop (for [`Credentials`]).
    ///
    /// # Errors
    /// `result` fails to serialize.
    pub fn encode_result<T: Serialize>(id: u64, result: &T) -> Result<Zeroizing<Vec<u8>>> {
        #[derive(Serialize)]
        struct Success<'a, T> {
            id: u64,
            result: &'a T,
        }
        let mut buf = Zeroizing::new(Vec::with_capacity(1024));
        serde_json::to_writer(&mut *buf, &Success { id, result })?;
        Ok(buf)
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Outcome {
    Result(Value),
    Error(ErrorBody),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ErrorBody {
    pub code: ErrorCode,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ErrorCode {
    NotPaired,
    PairingDenied,
    Locked,
    NotFound,
    UrlMismatch,
    InvalidRequest,
    DesktopNotRunning,
    /// Secret-access limit reached: the user confirms the master password in the desktop app.
    ReauthRequired,
    /// `excludeCredentials` matched a stored passkey.
    PasskeyExists,
    /// The vault is read-only for this account (viewer).
    ReadOnly,
    /// Settings → AI agents is off on this device.
    AgentsOff,
    /// The user denied the request, or did not answer in time.
    Denied,
    /// The reference or target is in a vault not allowed for AI agents.
    VaultNotAllowed,
    /// A reference's item title matches several items; the item id is needed.
    Ambiguous,
    Internal,
}

/// Unsolicited desktop event: `{"event": "locked" | "unlocked"}`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Event {
    pub event: EventKind,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EventKind {
    Locked,
    Unlocked,
}

/// `status` result.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Status {
    pub version: u32,
    pub paired: bool,
    pub unlocked: bool,
}

/// `sync` result: totals over the account's vaults.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct SyncSummary {
    /// Vaults that sync (folder, server or direct); 0 = nothing set up.
    pub attached: u32,
    pub pushed: u32,
    pub pulled: u32,
    /// Edits made on two devices at once; the app lists them.
    pub conflicts: u32,
    /// Vaults whose run failed; details in the app.
    pub failed: u32,
    /// Methods that failed independently of a vault-level error.
    #[serde(default)]
    pub transport_errors: u32,
    /// Device logs that could not be read.
    #[serde(default)]
    pub device_errors: u32,
}

/// `pair` result. `token` only right after the user approved this request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PairResult {
    pub paired: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token: Option<PairToken>,
}

/// `suggest` result.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SuggestResult {
    pub unlocked: bool,
    pub items: Vec<Suggestion>,
}

/// `search` result.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SearchResult {
    pub items: Vec<Suggestion>,
}

/// Index-tier view of an item; no secrets.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Suggestion {
    pub id: String,
    /// Unlocked login selection. Revalidated before adding a site.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vault: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revision: Option<String>,
    pub title: String,
    pub username: Option<String>,
    /// Item type, e.g. `login`.
    pub kind: String,
    pub has_password: bool,
    pub has_totp: bool,
    /// Writable login or standalone OTP with valid HOTP; absent in older/locked peers.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub has_hotp: bool,
    /// Unambiguous writable custom HOTP fields; absent in older/locked peers.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub custom_hotps: Vec<CustomHotp>,
    /// How the item matched the page; `None` in `search` results for other sites.
    #[serde(rename = "match")]
    pub matched: Option<Match>,
}

/// Custom OTP field identity, without the seed, counter or generated code.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CustomHotpSource {
    Id(String),
    Label(String),
}

/// Popup action metadata. Legacy labels are exact and case-sensitive.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CustomHotp {
    pub label: String,
    pub source: CustomHotpSource,
}

/// Wire form of the URL match kind (`rs-pass-autofill` `MatchKind`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Match {
    Exact,
    Host,
    Domain,
    Regex,
}

/// `fill` result. Encode with [`Response::encode_result`].
#[derive(Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Credentials {
    pub username: Option<String>,
    pub password: Option<Zeroizing<String>>,
    /// Current TOTP code.
    pub totp: Option<Zeroizing<String>>,
}

impl std::fmt::Debug for Credentials {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Credentials")
            .field("username", &self.username.as_ref().map(|_| ".."))
            .field("password", &self.password.as_ref().map(|_| ".."))
            .field("totp", &self.totp.as_ref().map(|_| ".."))
            .finish()
    }
}

/// `passkey_list` entry: a login holding a passkey for the requested RP ID.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PasskeyAccount {
    /// Item id.
    pub id: String,
    /// Unpadded base64url.
    pub credential_id: String,
    pub user_name: String,
    pub user_display_name: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PasskeyListResult {
    pub items: Vec<PasskeyAccount>,
}

/// `passkey_create` / `passkey_get` result: the `WebAuthn` response JSON for the page.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PasskeyResult {
    pub credential: Value,
}

#[cfg(test)]
mod tests;
