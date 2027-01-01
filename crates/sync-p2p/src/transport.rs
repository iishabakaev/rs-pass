//! [`Transport`] over peers: pull each device's log from the peer that has most of it;
//! pushing commits locally (peers pull), so push and join writes are no-ops here.

use std::collections::BTreeMap;

use iroh::endpoint::Connection;
use rs_pass_model::{DeviceId, VaultId};
use rs_pass_sync_client::{Pulled, Transport};
use rs_pass_sync_proto::server::Heads;
use rs_pass_sync_proto::{Authority, Cursor, JoinInfo, LogRead, continue_log};

use crate::node::{Node, PeerAddr};
use crate::protocol::{Op, Reply, Request, request};
use crate::{Error, Result};

/// Per peer and round: an offline peer costs at most this, peers are dialled at once.
#[cfg(not(feature = "test-util"))]
const PEER_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);
/// `test-util`: tests with an unreachable peer wait less.
#[cfg(feature = "test-util")]
const PEER_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(2);

type ClientResult<T> = rs_pass_sync_client::Result<T>;

fn peer(op: &'static str) -> impl Fn(Error) -> rs_pass_sync_client::Error {
    move |e| match e {
        Error::Proto(e @ rs_pass_sync_proto::Error::Pruned(_)) => e.into(),
        other => rs_pass_sync_client::Error::Peer {
            op,
            reason: other.to_string(),
        },
    }
}

/// Peers of one vault, reached through `node`. Dial only certified devices of the vault: the
/// QUIC handshake proves the peer holds that device key.
#[derive(Debug)]
pub struct PeerTransport<'a> {
    node: &'a Node,
    vault: VaultId,
    peers: Vec<PeerAddr>,
    unreachable: std::sync::atomic::AtomicUsize,
    /// Peers reached in this round (one dial per peer and transport).
    reached: std::sync::Mutex<Option<Vec<Peer>>>,
}

impl Node {
    #[must_use]
    pub fn transport(&self, vault: VaultId, peers: Vec<PeerAddr>) -> PeerTransport<'_> {
        PeerTransport {
            node: self,
            vault,
            peers,
            unreachable: std::sync::atomic::AtomicUsize::new(0),
            reached: std::sync::Mutex::new(None),
        }
    }
}

#[derive(Debug, Clone)]
struct Peer {
    connection: Connection,
    heads: Heads,
}

impl PeerTransport<'_> {
    fn req(&self, op: Op) -> Request {
        Request {
            vault: self.vault,
            op,
        }
    }

    /// Reachable peers with their heads, dialled at once; the others are counted in
    /// `unreachable`.
    async fn reach(&self) -> Result<Vec<Peer>> {
        if let Some(peers) = self.reached.lock().ok().and_then(|r| r.clone()) {
            return Ok(peers);
        }
        let mut tasks = tokio::task::JoinSet::new();
        for addr in self.peers.clone() {
            let endpoint = self.node.endpoint().clone();
            let request_heads = self.req(Op::Heads);
            tasks.spawn(async move {
                let connecting = endpoint.connect(addr.to_endpoint()?, crate::SYNC_ALPN);
                let connection = tokio::time::timeout(PEER_TIMEOUT, connecting)
                    .await
                    .map_err(|_| Error::Timeout)?
                    .map_err(|e| Error::Connect(e.to_string()))?;
                match request(&connection, &request_heads).await? {
                    Reply::Heads(heads) => Ok(Peer { connection, heads }),
                    Reply::Error(_) => Err(Error::Protocol("peer refused this device")),
                    _ => Err(Error::Protocol("unexpected reply")),
                }
            });
        }
        let (mut out, mut failed) = (Vec::new(), 0);
        while let Some(done) = tasks.join_next().await {
            match done {
                Ok(Ok(peer)) => out.push(peer),
                _ => failed += 1,
            }
        }
        self.unreachable
            .store(failed, std::sync::atomic::Ordering::Relaxed);
        if let Ok(mut cache) = self.reached.lock() {
            *cache = Some(out.clone());
        }
        Ok(out)
    }

    /// Peers the last call could not reach or that refused this device.
    #[must_use]
    pub fn unreachable(&self) -> usize {
        self.unreachable.load(std::sync::atomic::Ordering::Relaxed)
    }

    /// Peers the last call reached (handshake and heads).
    #[must_use]
    pub fn reached(&self) -> usize {
        self.reached
            .lock()
            .ok()
            .and_then(|r| r.as_ref().map(Vec::len))
            .unwrap_or(0)
    }

    /// Frames of `device` after `known` from the peer announcing the longest log; the next
    /// one if it fails, so a peer announcing a head it does not serve (or a fork) cannot keep
    /// the others from serving the log.
    async fn read_any(
        &self,
        peers: &[Peer],
        device: DeviceId,
        auth: &dyn Authority,
        known: Cursor,
        include_first: bool,
    ) -> Result<LogRead> {
        let mut last = Error::Protocol("no peer reachable");
        for peer in by_head(peers, device) {
            if head_of(&peer.heads, device).is_none() {
                continue;
            }
            match self
                .read_from(peer, device, auth, known, include_first)
                .await
            {
                Ok(read) => return Ok(read),
                Err(e) => last = e,
            }
        }
        Err(last)
    }

    /// Frames of `device` after `known` from `peer`; a peer behind `known` gives nothing.
    async fn read_from(
        &self,
        peer: &Peer,
        device: DeviceId,
        auth: &dyn Authority,
        known: Cursor,
        include_first: bool,
    ) -> Result<LogRead> {
        let head = head_of(&peer.heads, device).unwrap_or(Cursor::START);
        let mut out = LogRead {
            cert: None,
            first: None,
            base: None,
            frames: Vec::new(),
            raw: Vec::new(),
            cursor: known,
            incomplete_tail: false,
        };
        if head.seq == known.seq && head.hash != known.hash {
            return Err(rs_pass_sync_proto::Error::Fork.into());
        }
        let mut need_certificate = include_first && head.seq == known.seq && known.seq > 0;
        if head.seq <= known.seq && !need_certificate {
            return Ok(out);
        }
        while need_certificate || out.cursor.seq < head.seq {
            need_certificate = false;
            let Reply::Log(chunk) =
                request(&peer.connection, &self.req(Op::Log(device, out.cursor.seq))).await?
            else {
                return Err(Error::Protocol("unexpected reply"));
            };
            if let Some(base) = chunk.base {
                let base = Cursor::from(base);
                if out.cursor.seq < base.seq {
                    return Err(rs_pass_sync_proto::Error::Pruned(base).into());
                }
                if out.cursor.seq == base.seq && out.cursor != base {
                    return Err(rs_pass_sync_proto::Error::Fork.into());
                }
                out.base = Some(base);
            }
            let read = continue_log(
                &chunk.first,
                &chunk.frames,
                auth,
                self.vault,
                device,
                &out.cursor,
            )?;
            if read.frames.is_empty() && out.cursor.seq < head.seq {
                return Err(Error::Protocol("peer sent no frames"));
            }
            out.cert = out.cert.or(read.cert);
            out.first = out.first.or(read.first);
            out.frames.extend(read.frames);
            out.raw.extend(read.raw);
            out.cursor = read.cursor;
        }
        Ok(out)
    }
}

fn head_of(heads: &Heads, device: DeviceId) -> Option<Cursor> {
    heads
        .devices
        .iter()
        .find(|d| d.device_id == device)
        .map(|d| d.head.into())
}

/// Peers by the length of `device`'s log they announce, longest first.
fn by_head(peers: &[Peer], device: DeviceId) -> Vec<&Peer> {
    let mut out: Vec<&Peer> = peers.iter().collect();
    out.sort_by_key(|p| std::cmp::Reverse(head_of(&p.heads, device).map_or(0, |c| c.seq)));
    out
}

impl Transport for PeerTransport<'_> {
    fn read_activity(
        &self,
        device: DeviceId,
        roster: &rs_pass_sync_proto::membership::Roster,
    ) -> ClientResult<Option<Vec<u8>>> {
        use rs_pass_sync_proto::activity::ActivityPacket;
        self.node.block_on(async {
            let peers = self.reach().await.map_err(peer("reach activity peers"))?;
            let mut best = None;
            for peer in by_head(&peers, device) {
                let op = self.req(Op::Activity(device));
                let Ok(Ok(Reply::Join(Some(bytes)))) =
                    tokio::time::timeout(PEER_TIMEOUT, request(&peer.connection, &op)).await
                else {
                    continue;
                };
                let Ok(packet) = ActivityPacket::decode(&bytes) else {
                    continue;
                };
                if packet.cert().device_id != device
                    || packet.vault() != self.vault
                    || ActivityPacket::actor(packet.cert(), roster).is_err()
                {
                    continue;
                }
                if best
                    .as_ref()
                    .is_none_or(|(version, _)| *version < packet.version())
                {
                    best = Some((packet.version(), bytes));
                }
            }
            Ok(best.map(|(_, packet)| packet))
        })
    }

    fn retained_checkpoint(&self) -> ClientResult<Option<rs_pass_sync_proto::RetainedProof>> {
        crate::transport_log::run("retained_checkpoint", || {
            self.node.block_on(async {
                for peer in self.reach().await.unwrap_or_default() {
                    if let Ok(Reply::Join(Some(bytes))) =
                        request(&peer.connection, &self.req(Op::RetainedCheckpoint)).await
                        && let Ok(proof) = rs_pass_sync_proto::RetainedProof::from_cbor(&bytes)
                    {
                        return Ok(Some(proof));
                    }
                }
                Ok(None)
            })
        })
    }
    fn read_join(&self) -> ClientResult<Option<JoinInfo>> {
        crate::transport_log::run("read_join", || {
            self.node.block_on(async {
                for peer in self.reach().await.unwrap_or_default() {
                    if let Ok(Reply::Join(Some(bytes))) =
                        request(&peer.connection, &self.req(Op::Join)).await
                    {
                        return Ok(Some(JoinInfo::from_cbor(&bytes)?));
                    }
                }
                Ok(None)
            })
        })
    }

    fn write_join(&self, _join: &JoinInfo) -> ClientResult<()> {
        crate::transport_log::run("write_join", || Ok(()))
    }

    fn replace_join(&self, _join: &JoinInfo) -> ClientResult<()> {
        crate::transport_log::run("replace_join", || Ok(()))
    }

    fn devices(&self) -> ClientResult<Vec<DeviceId>> {
        crate::transport_log::run("devices", || {
            let peers = self
                .node
                .block_on(self.reach())
                .map_err(peer("list devices"))?;
            let mut out: Vec<DeviceId> = peers
                .iter()
                .flat_map(|p| p.heads.devices.iter().map(|d| d.device_id))
                .collect();
            out.sort();
            out.dedup();
            Ok(out)
        })
    }

    fn push(
        &self,
        _device: DeviceId,
        _auth: &dyn Authority,
        _expected: &Cursor,
        _frames: &[Vec<u8>],
    ) -> ClientResult<()> {
        crate::transport_log::run("push", || Ok(()))
    }

    fn read(
        &self,
        device: DeviceId,
        auth: &dyn Authority,
        known: Option<&Cursor>,
    ) -> ClientResult<LogRead> {
        crate::transport_log::run("read", || {
            let known = known.copied().unwrap_or(Cursor::START);
            self.node
                .block_on(async {
                    let peers = self.reach().await?;
                    self.read_any(&peers, device, auth, known, false).await
                })
                .map_err(peer("read device log"))
        })
    }

    fn read_anchored(
        &self,
        device: DeviceId,
        auth: &dyn Authority,
        known: &Cursor,
    ) -> ClientResult<LogRead> {
        crate::transport_log::run("read", || {
            self.node
                .block_on(async {
                    let peers = self.reach().await?;
                    self.read_any(&peers, device, auth, *known, true).await
                })
                .map_err(peer("read device log"))
        })
    }

    fn pull(
        &self,
        own: DeviceId,
        auth: &dyn Authority,
        known: &BTreeMap<DeviceId, Cursor>,
    ) -> ClientResult<Vec<Pulled>> {
        crate::transport_log::run("pull", || {
            if self.peers.is_empty() {
                return Ok(Vec::new());
            }
            self.node.block_on(async {
                let peers = self.reach().await.map_err(peer("reach peers"))?;
                let mut devices: Vec<DeviceId> = peers
                    .iter()
                    .flat_map(|p| p.heads.devices.iter().map(|d| d.device_id))
                    .filter(|d| *d != own)
                    .collect();
                devices.sort();
                devices.dedup();
                let mut out = Vec::with_capacity(devices.len());
                for device in devices {
                    let start = known.get(&device).copied().unwrap_or(Cursor::START);
                    crate::transport_log::started("read");
                    let read = self
                        .read_any(&peers, device, auth, start, false)
                        .await
                        .map_err(peer("read device log"));
                    crate::transport_log::finished("read", &read);
                    out.push(Pulled { device, read });
                }
                Ok(out)
            })
        })
    }
}

impl From<Error> for rs_pass_sync_client::Error {
    fn from(e: Error) -> Self {
        match e {
            Error::Proto(p) => Self::Proto(p),
            other => Self::Peer {
                op: "p2p",
                reason: other.to_string(),
            },
        }
    }
}
