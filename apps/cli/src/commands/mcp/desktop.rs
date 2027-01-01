//! `rs-pass mcp` → desktop app: the browser bridge socket and key-file handshake, as peer
//! `Browser::Agent` named after the MCP client (`docs/tech/ai-agents.md`). One request at a
//! time; the connection lives as long as this process, so "Allow this agent" covers it.

use std::path::PathBuf;
use std::sync::Mutex;
use std::time::Duration;

use rs_pass_bridge::{
    BridgeKey, Browser, Call, ErrorBody, ErrorCode, Request, Stream, client_handshake, connect,
    key_path, read_frame, write_frame,
};
use rs_pass_diagnostics::Cause;
use serde::Deserialize;
use serde::de::DeserializeOwned;
use zeroize::Zeroizing;

const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(5);
/// Unlock wait (2 min) plus the approval dialog (110 s), with room.
const REPLY_TIMEOUT: Duration = Duration::from_mins(5);

#[derive(Debug)]
pub(crate) enum Failure {
    /// No desktop listening, it refused the handshake (other version, other key), or the
    /// connection closed before an answer.
    Unreachable,
    /// The request could not be written: it never reached the desktop.
    NotSent,
    /// No answer within [`REPLY_TIMEOUT`].
    NoAnswer,
    Code(ErrorCode),
    #[cfg(unix)]
    SessionUnavailable,
    SessionCode(ErrorCode),
}

impl Failure {
    pub(super) fn cause(&self) -> Option<Cause> {
        let cause = match self {
            Self::Unreachable | Self::NotSent => Cause::named("BRIDGE", "OFFLINE"),
            Self::NoAnswer => Cause::named("BRIDGE", "TIMEOUT"),
            #[cfg(unix)]
            Self::SessionUnavailable => Cause::named("SESSION", "OFFLINE"),
            Self::SessionCode(code) | Self::Code(code) => match code {
                ErrorCode::Locked
                | ErrorCode::AgentsOff
                | ErrorCode::Denied
                | ErrorCode::VaultNotAllowed
                | ErrorCode::Ambiguous
                | ErrorCode::ReauthRequired => return None,
                ErrorCode::NotFound => Cause::named("VAULT", "NOTFOUND"),
                ErrorCode::ReadOnly => Cause::named("VAULT", "READONLY"),
                ErrorCode::InvalidRequest => Cause::named("BRIDGE", "INVALID"),
                ErrorCode::DesktopNotRunning => Cause::named("BRIDGE", "OFFLINE"),
                _ => Cause::new("APP"),
            },
        };
        Some(cause)
    }

    /// Plain facts for the agent; no instructions.
    pub(crate) fn text(&self) -> String {
        match self {
            Self::Unreachable | Self::NotSent => {
                "The rs-pass desktop app is not running or not reachable from this process.".into()
            }
            Self::NoAnswer => "The rs-pass desktop app did not answer in time.".into(),
            #[cfg(unix)]
            Self::SessionUnavailable => "The rs-pass CLI unlock session is unavailable.".into(),
            Self::SessionCode(ErrorCode::AgentsOff) => {
                "The rs-pass CLI unlock session has no MCP policy.".into()
            }
            Self::SessionCode(ErrorCode::Denied) => {
                "The rs-pass CLI unlock session policy denied this request.".into()
            }
            Self::SessionCode(ErrorCode::InvalidRequest) => {
                "This request is unavailable in the CLI unlock session backend.".into()
            }
            Self::SessionCode(ErrorCode::Locked) => "The rs-pass CLI unlock session ended.".into(),
            Self::SessionCode(code) => Self::Code(*code).text(),
            Self::Code(code) => match code {
                ErrorCode::AgentsOff => {
                    "AI agents are turned off in the rs-pass desktop app (Settings, AI agents)."
                        .into()
                }
                ErrorCode::Locked => "The rs-pass vault is locked.".into(),
                ErrorCode::Denied => "The user denied this request in rs-pass.".into(),
                ErrorCode::VaultNotAllowed => {
                    "That vault is not allowed for AI agents in rs-pass.".into()
                }
                ErrorCode::NotFound => {
                    "No such item or field in the vaults allowed for AI agents.".into()
                }
                ErrorCode::Ambiguous => {
                    "The item title matches several items; an item id names one.".into()
                }
                ErrorCode::ReauthRequired => {
                    "rs-pass asks the user for the master password: many secrets were used in a \
                     short time."
                        .into()
                }
                ErrorCode::ReadOnly => "That vault is read-only for this account.".into(),
                ErrorCode::InvalidRequest => "rs-pass refused the request as invalid.".into(),
                other => format!("rs-pass failed ({other:?})."),
            },
        }
    }
}

/// Any frame: a reply `{"id", …}` or an event without `id`.
#[derive(Deserialize)]
struct Head {
    id: Option<u64>,
}

#[derive(Deserialize)]
pub(crate) struct Reply<T> {
    pub(crate) result: Option<T>,
    pub(crate) error: Option<ErrorBody>,
}

#[derive(Debug)]
pub(crate) struct Desktop {
    data_dir: PathBuf,
    link: Mutex<Link>,
}

#[derive(Debug, Default)]
struct Link {
    stream: Option<Stream>,
    /// Agent name the stream was opened with.
    agent: String,
    next_id: u64,
}

impl Desktop {
    pub(crate) fn new(data_dir: PathBuf) -> Self {
        Self {
            data_dir,
            link: Mutex::new(Link::default()),
        }
    }

    /// Sends `call` as `agent` and waits for its answer. Blocking.
    pub(crate) fn call<T: DeserializeOwned>(&self, agent: &str, call: &Call) -> Result<T, Failure> {
        let mut link = self.link.lock().map_err(|_| Failure::Unreachable)?;
        if link.agent != agent {
            link.stream = None;
        }
        // A kept connection may be stale (desktop restarted). Only a request that could not be
        // written is sent again: one the desktop may have read (a dialog shown, a password
        // saved, a reveal counted) never is.
        let reused = link.stream.is_some();
        match self.attempt(&mut link, agent, call) {
            Err(Failure::NotSent) if reused => self.attempt(&mut link, agent, call),
            other => other,
        }
    }

    fn attempt<T: DeserializeOwned>(
        &self,
        link: &mut Link,
        agent: &str,
        call: &Call,
    ) -> Result<T, Failure> {
        if link.stream.is_none() {
            link.stream = Some(self.open(agent).ok_or(Failure::Unreachable)?);
            agent.clone_into(&mut link.agent);
        }
        link.next_id += 1;
        let id = link.next_id;
        let outcome = exchange(link.stream.as_mut().ok_or(Failure::Unreachable)?, id, call);
        if matches!(
            outcome,
            Err(Failure::Unreachable | Failure::NotSent | Failure::NoAnswer)
        ) {
            link.stream = None;
        }
        outcome
    }

    fn open(&self, agent: &str) -> Option<Stream> {
        let key = BridgeKey::load(&key_path(&self.data_dir)).ok()?;
        let mut stream = connect(&self.data_dir).ok()?;
        stream.set_recv_timeout(Some(HANDSHAKE_TIMEOUT)).ok()?;
        client_handshake(&mut stream, &key, agent, Browser::Agent).ok()?;
        stream.set_recv_timeout(Some(REPLY_TIMEOUT)).ok()?;
        Some(stream)
    }
}

fn exchange<T: DeserializeOwned>(stream: &mut Stream, id: u64, call: &Call) -> Result<T, Failure> {
    let request = Request {
        id,
        call: call.clone(),
        token: None,
    };
    let bytes = serde_json::to_vec(&request).map_err(|_| Failure::Code(ErrorCode::Internal))?;
    write_frame(stream, &bytes).map_err(|_| Failure::NotSent)?;
    loop {
        let frame = match read_frame(stream) {
            Ok(Some(frame)) => Zeroizing::new(frame),
            Ok(None) => return Err(Failure::Unreachable),
            Err(_) => return Err(Failure::NoAnswer),
        };
        let head: Head =
            serde_json::from_slice(&frame).map_err(|_| Failure::Code(ErrorCode::Internal))?;
        // Lock/unlock events, or a late answer to a request given up on.
        if head.id != Some(id) {
            continue;
        }
        let reply: Reply<T> =
            serde_json::from_slice(&frame).map_err(|_| Failure::Code(ErrorCode::Internal))?;
        return match (reply.result, reply.error) {
            (Some(result), _) => Ok(result),
            (None, Some(error)) => Err(Failure::Code(error.code)),
            (None, None) => Err(Failure::Code(ErrorCode::Internal)),
        };
    }
}
