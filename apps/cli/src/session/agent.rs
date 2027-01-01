//! Unlock session client and wire format (`docs/product/cli.md` § Unlock session). One request
//! per connection: a request byte, for reveals followed by the 16-byte item id; the agent
//! answers with one status byte, for `KEYS` followed by the keys.

use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use anyhow::Context as _;
use rs_pass_crypto::{Kek, SecretKey};
use rs_pass_model::ItemId;
use secrecy::{ExposeSecret, SecretString};
use zeroize::Zeroizing;

/// Env var naming the agent socket in the shell that ran `eval "$(rs-pass unlock)"`.
pub(crate) const ENV: &str = "RS_PASS_SESSION";

pub(crate) const KEYS: u8 = b'K';
/// Secret field revealed or copied: counts toward every limit of `SecretGuard::check`.
pub(crate) const REVEAL: u8 = b'R';
/// TOTP code shown: counts toward the per-session item cap only (`SecretGuard::check_session`).
pub(crate) const CODE: u8 = b'T';
pub(crate) const LOCK: u8 = b'L';
#[cfg(unix)]
pub(crate) const MCP: u8 = b'M';

pub(crate) const OK: u8 = 0;
/// Refused: wrong peer, or a limit was hit and the session ended.
#[cfg(unix)]
pub(crate) const REFUSED: u8 = 1;

const KEK_LEN: usize = 32;

/// Session this process unlocked through; reveals are reported to it.
static USED: OnceLock<PathBuf> = OnceLock::new();

/// Socket of a new session: `<data dir>/session/agent.sock`.
pub(crate) fn default_socket() -> Option<PathBuf> {
    rs_pass_vault::default_data_dir().map(|d| d.join("session").join("agent.sock"))
}

/// Socket from `RS_PASS_SESSION`, if set.
pub(crate) fn from_env() -> Option<PathBuf> {
    std::env::var_os(ENV)
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
}

/// Why no keys came back.
#[derive(Debug)]
pub(crate) enum NoKeys {
    /// No agent listens there (locked, timed out, never started).
    Gone,
    /// The agent refused this process.
    Refused,
}

/// KEK and Secret Key from the agent at `socket`.
pub(crate) fn keys(socket: &Path) -> Result<(Kek, SecretKey), NoKeys> {
    let mut stream = connect(socket).map_err(|_| NoKeys::Gone)?;
    match request(&mut stream, KEYS, None) {
        Ok(OK) => {}
        Ok(_) => return Err(NoKeys::Refused),
        Err(_) => return Err(NoKeys::Gone),
    }
    read_keys(&mut stream).map_err(|_| NoKeys::Gone)
}

pub(crate) fn mcp<T: serde::de::DeserializeOwned>(
    socket: &Path,
    call: &rs_pass_bridge::Call,
) -> Result<T, crate::commands::mcp::desktop::Failure> {
    use crate::commands::mcp::desktop::Failure;
    #[cfg(unix)]
    {
        use crate::commands::mcp::desktop::Reply;

        let mut stream = connect(socket).map_err(|_| Failure::SessionUnavailable)?;
        stream
            .set_write_timeout(Some(std::time::Duration::from_secs(5)))
            .map_err(|_| Failure::SessionUnavailable)?;
        let body = serde_json::to_vec(call).map_err(|_| Failure::SessionUnavailable)?;
        stream
            .write_all(&[MCP])
            .map_err(|_| Failure::SessionUnavailable)?;
        rs_pass_bridge::write_frame(&mut stream, &body).map_err(|_| Failure::SessionUnavailable)?;
        let frame = read_mcp_reply(&mut stream).map_err(|_| Failure::SessionUnavailable)?;
        let reply: Reply<T> =
            serde_json::from_slice(&frame).map_err(|_| Failure::SessionUnavailable)?;
        match (reply.result, reply.error) {
            (Some(result), None) => Ok(result),
            (None, Some(error)) => Err(Failure::SessionCode(error.code)),
            _ => Err(Failure::SessionUnavailable),
        }
    }
    #[cfg(not(unix))]
    {
        let _ = (socket, call);
        Err(Failure::SessionCode(
            rs_pass_bridge::ErrorCode::InvalidRequest,
        ))
    }
}

#[cfg(unix)]
fn read_mcp_reply(stream: &mut Stream) -> std::io::Result<Zeroizing<Vec<u8>>> {
    let mut length = [0u8; 4];
    stream.read_exact(&mut length)?;
    let length = usize::try_from(u32::from_le_bytes(length)).unwrap_or(usize::MAX);
    if length > rs_pass_bridge::MAX_FRAME {
        return Err(std::io::ErrorKind::InvalidData.into());
    }
    let mut frame = Zeroizing::new(vec![0u8; length]);
    stream.read_exact(&mut frame)?;
    Ok(frame)
}

/// Remember that this process unlocked through `socket`.
pub(crate) fn mark_used(socket: PathBuf) {
    let _ = USED.set(socket);
}

/// Before an item secret leaves this process: asks the session (if one unlocked it) whether
/// the secret-access limits allow it. `code`: a TOTP code rather than a stored secret.
pub(crate) fn reveal(item: ItemId, code: bool) -> anyhow::Result<()> {
    let Some(socket) = USED.get() else {
        return Ok(());
    };
    let op = if code { CODE } else { REVEAL };
    let status = connect(socket).and_then(|mut s| request(&mut s, op, Some(item)));
    if matches!(status, Ok(OK)) {
        return Ok(());
    }
    anyhow::bail!(
        "the unlock session ended: too many secrets read (or it timed out); \
         run `eval \"$(rs-pass unlock)\"` to type the master password again"
    )
}

/// Ends the session at `socket`; `false` if none was listening.
pub(crate) fn lock(socket: &Path) -> bool {
    connect(socket)
        .and_then(|mut s| request(&mut s, LOCK, None))
        .is_ok()
}

/// Ends the session in `RS_PASS_SESSION` and the one of this data dir; `false` if none was
/// listening.
pub(crate) fn lock_all() -> bool {
    let env = from_env().is_some_and(|s| lock(&s));
    let default = default_socket().is_some_and(|s| lock(&s));
    env || default
}

/// KEK, then the Secret Key text with a one-byte length (parent → agent, agent → client).
#[cfg(unix)]
pub(crate) fn write_keys(
    out: &mut impl Write,
    kek: &Kek,
    secret_key: &SecretKey,
) -> std::io::Result<()> {
    let text = secret_key.to_text();
    let text = text.expose_secret().as_bytes();
    let len = u8::try_from(text.len()).map_err(|_| std::io::ErrorKind::InvalidData)?;
    out.write_all(kek.to_bytes().as_slice())?;
    out.write_all(&[len])?;
    out.write_all(text)?;
    out.flush()
}

/// Read the raw KEK bytes and Secret Key text in the agent's wire format.
pub(crate) fn read_raw_keys(
    input: &mut impl Read,
) -> anyhow::Result<(Zeroizing<[u8; KEK_LEN]>, SecretString)> {
    let mut kek = Zeroizing::new([0u8; KEK_LEN]);
    input.read_exact(kek.as_mut_slice())?;
    let mut len = [0u8];
    input.read_exact(&mut len)?;
    // Sized before filling: a growing buffer would leave unzeroized copies.
    let mut text = Zeroizing::new(vec![0u8; usize::from(len[0])]);
    input.read_exact(&mut text)?;
    let text = std::str::from_utf8(&text).context("Secret Key")?;
    Ok((kek, SecretString::from(text)))
}

fn read_keys(input: &mut impl Read) -> anyhow::Result<(Kek, SecretKey)> {
    let (kek, text) = read_raw_keys(input)?;
    Ok((
        Kek::from_bytes(&kek),
        SecretKey::parse(text.expose_secret())?,
    ))
}

#[cfg(unix)]
type Stream = std::os::unix::net::UnixStream;

#[cfg(unix)]
fn connect(socket: &Path) -> std::io::Result<Stream> {
    let stream = Stream::connect(socket)?;
    stream.set_read_timeout(Some(std::time::Duration::from_secs(10)))?;
    Ok(stream)
}

#[cfg(not(unix))]
type Stream = std::io::Empty;

#[cfg(not(unix))]
fn connect(_: &Path) -> std::io::Result<Stream> {
    Err(std::io::ErrorKind::Unsupported.into())
}

fn request(stream: &mut Stream, op: u8, item: Option<ItemId>) -> std::io::Result<u8> {
    let mut message = vec![op];
    if let Some(item) = item {
        message.extend_from_slice(item.as_bytes());
    }
    stream.write_all(&message)?;
    let mut status = [0u8];
    stream.read_exact(&mut status)?;
    Ok(status[0])
}
