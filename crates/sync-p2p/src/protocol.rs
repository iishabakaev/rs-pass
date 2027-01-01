//! `rs-pass/sync/1`: one bi-stream per request; join file, heads and log chunks of one vault,
//! answered only to certified devices of that vault (`docs/tech/sync.md` § P2P transport).

use std::sync::Arc;

use iroh::endpoint::Connection;
use iroh::protocol::{AcceptError, ProtocolHandler};
use minicbor::{Decode, Encode};
use rs_pass_model::{DeviceId, VaultId};
use rs_pass_sync_proto::server::{ErrorCode, Heads, LogChunk, MAX_CHUNK};

use crate::{Error, Result};

pub const SYNC_ALPN: &[u8] = b"rs-pass/sync/1";
pub const PAIR_ALPN: &[u8] = b"rs-pass/pair/1";

const MAX_REQUEST: usize = 4 * 1024;
/// Chunk plus CBOR framing.
pub(crate) const MAX_REPLY: usize = MAX_CHUNK + 64 * 1024;

/// What a device serves: its stored logs and join file. Blocking (called on a blocking
/// thread); must not need the unlocked vault.
pub trait LogSource: Send + Sync + std::fmt::Debug + 'static {
    /// `endpoint` (a device Ed25519 key) is a certified, current device of `vault`.
    fn allowed(&self, vault: VaultId, endpoint: &[u8; 32]) -> bool;
    /// Newest join file CBOR known here.
    fn join(&self, vault: VaultId) -> Option<Vec<u8>>;
    /// Durable proof for a compacted log generation served by this peer.
    fn retained_checkpoint(&self, _: VaultId) -> Option<Vec<u8>> {
        None
    }
    /// A current owner's packet read or the author's own replay check.
    fn activity(&self, _: VaultId, _: DeviceId, _: &[u8; 32]) -> Option<Vec<u8>> {
        None
    }
    fn heads(&self, vault: VaultId) -> Option<Heads>;
    /// Frames of `device` after `after`, at most `max` bytes (at least one frame if any);
    /// `first` = frame 1 when `after > 0`.
    fn chunk(&self, vault: VaultId, device: DeviceId, after: u64, max: usize) -> Option<LogChunk>;
}

#[derive(Debug, Clone, Encode, Decode)]
#[cbor(map)]
pub(crate) struct Request {
    #[n(0)]
    pub(crate) vault: VaultId,
    #[n(1)]
    pub(crate) op: Op,
}

#[derive(Debug, Clone, Encode, Decode)]
#[cbor(flat)]
pub(crate) enum Op {
    #[n(0)]
    Join,
    #[n(1)]
    Heads,
    #[n(2)]
    Log(#[n(0)] DeviceId, #[n(1)] u64),
    #[n(3)]
    RetainedCheckpoint,
    #[n(4)]
    Activity(#[n(0)] DeviceId),
}

#[derive(Debug, Clone, Encode, Decode)]
#[cbor(flat)]
pub(crate) enum Reply {
    #[n(0)]
    Join(
        #[n(0)]
        #[cbor(with = "minicbor::bytes")]
        Option<Vec<u8>>,
    ),
    #[n(1)]
    Heads(#[n(0)] Heads),
    #[n(2)]
    Log(#[n(0)] LogChunk),
    #[n(3)]
    Error(#[n(0)] ErrorCode),
}

pub(crate) fn encode<T: Encode<()>>(value: &T) -> Result<Vec<u8>> {
    minicbor::to_vec(value).map_err(|_| Error::Protocol("cannot encode"))
}

pub(crate) fn decode<'b, T: Decode<'b, ()>>(bytes: &'b [u8]) -> Result<T> {
    minicbor::decode(bytes).map_err(|_| Error::Protocol("invalid CBOR"))
}

#[derive(Debug, Clone)]
pub(crate) struct SyncHandler {
    source: Arc<dyn LogSource>,
    seen: Arc<crate::node::Seen>,
}

impl SyncHandler {
    pub(crate) fn new(source: Arc<dyn LogSource>, seen: Arc<crate::node::Seen>) -> Self {
        Self { source, seen }
    }

    /// The reply, and whether `remote` is a certified device of the requested vault.
    fn answer(source: &dyn LogSource, remote: &[u8; 32], bytes: &[u8]) -> (Reply, bool) {
        let Ok(request) = decode::<Request>(bytes) else {
            return (Reply::Error(ErrorCode::Invalid), false);
        };
        if !source.allowed(request.vault, remote) {
            return (Reply::Error(ErrorCode::Forbidden), false);
        }
        let missing = Reply::Error(ErrorCode::NotFound);
        let reply = match request.op {
            Op::Join => Reply::Join(source.join(request.vault)),
            Op::RetainedCheckpoint => Reply::Join(source.retained_checkpoint(request.vault)),
            Op::Activity(device) => Reply::Join(source.activity(request.vault, device, remote)),
            Op::Heads => source.heads(request.vault).map_or(missing, Reply::Heads),
            Op::Log(device, after) => source
                .chunk(request.vault, device, after, MAX_CHUNK)
                .map_or(missing, Reply::Log),
        };
        (reply, true)
    }
}

/// Direct (IP) addresses of the open paths of `connection`.
fn direct_addrs(connection: &Connection) -> Vec<String> {
    connection
        .paths()
        .iter()
        .filter_map(|p| match p.remote_addr() {
            iroh::TransportAddr::Ip(addr) => Some(addr.to_string()),
            _ => None,
        })
        .collect()
}

impl ProtocolHandler for SyncHandler {
    async fn accept(&self, connection: Connection) -> Result<(), AcceptError> {
        let remote = *connection.remote_id().as_bytes();
        let mut recorded = false;
        while let Ok((mut send, mut recv)) = connection.accept_bi().await {
            let bytes = recv
                .read_to_end(MAX_REQUEST)
                .await
                .map_err(AcceptError::from_err)?;
            let source = Arc::clone(&self.source);
            let (reply, allowed) =
                tokio::task::spawn_blocking(move || Self::answer(source.as_ref(), &remote, &bytes))
                    .await
                    .map_err(AcceptError::from_err)?;
            // A certified device dialled in: it can be dialled back where it came from.
            if allowed && !recorded {
                self.seen.record(remote, direct_addrs(&connection));
                recorded = true;
            }
            let out = encode(&reply).map_err(AcceptError::from_err)?;
            send.write_all(&out).await.map_err(AcceptError::from_err)?;
            send.finish()?;
        }
        Ok(())
    }
}

/// One request on its own stream.
pub(crate) async fn request(connection: &Connection, request: &Request) -> Result<Reply> {
    let io = |e: &dyn std::fmt::Display| Error::Connect(e.to_string());
    let (mut send, mut recv) = connection.open_bi().await.map_err(|e| io(&e))?;
    send.write_all(&encode(request)?)
        .await
        .map_err(|e| io(&e))?;
    send.finish().map_err(|e| io(&e))?;
    let bytes = recv.read_to_end(MAX_REPLY).await.map_err(|e| io(&e))?;
    decode(&bytes)
}
