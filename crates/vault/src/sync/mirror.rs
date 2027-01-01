//! Reconcile a destination's signed chains against the vault's retained, verified copies.
use std::collections::{BTreeMap, BTreeSet};

use rs_pass_model::DeviceId;
use rs_pass_sync_client::{Pulled, Transport};
use rs_pass_sync_proto::{Authority, Cursor, DeviceCert, LogRead, RetainedProof, continue_log};
use rusqlite::{Connection, OpenFlags};

use super::history::{frame_batch, receipt, stored_cursor};
use super::round::SyncTarget;
use crate::{Error, Result, Vault};

#[derive(Debug)]
struct Chain {
    local: Cursor,
    seen: Cursor,
    cert: DeviceCert,
    limit: Option<u64>,
    base: Option<Cursor>,
}

#[derive(Debug)]
pub(super) struct Replica {
    conn: Connection,
    chains: BTreeMap<DeviceId, Chain>,
    own: DeviceId,
    target: SyncTarget,
    restored: bool,
    writer: bool,
    proof: Option<RetainedProof>,
}

#[derive(Debug, Default)]
pub(super) struct Delivery {
    pub(super) pushed: usize,
    pub(super) heads: BTreeMap<DeviceId, Cursor>,
    pub(super) own: Option<LogRead>,
    pub(super) pulled: Vec<Pulled>,
    pub(super) errors: Vec<(DeviceId, Error)>,
}

impl Vault {
    pub(super) fn replica(&self, target: &SyncTarget, restored: bool) -> Result<Replica> {
        let conn =
            Connection::open_with_flags(self.store.path(), OpenFlags::SQLITE_OPEN_READ_ONLY)?;
        conn.busy_timeout(std::time::Duration::from_secs(5))?;
        let mut chains = BTreeMap::new();
        let heads = self.log_heads()?;
        let revocations = self.revocations()?;
        let roster = self.roster()?;
        for row in self.store.devices()? {
            let cert = DeviceCert::from_cbor(&row.cert)?;
            let limit = revocations
                .get(&row.id)
                .map(|(r, _)| r.accepted_until)
                .into_iter()
                .chain(roster.as_ref().and_then(|r| r.frame_bound(&cert)))
                .min();
            chains.insert(
                row.id,
                Chain {
                    cert,
                    limit,
                    base: super::checkpoint::log_base(self.store.conn(), row.id)?,
                    local: heads.get(&row.id).copied().unwrap_or(Cursor::START),
                    seen: self
                        .cursor(&receipt(target, row.id))?
                        .unwrap_or(Cursor::START),
                },
            );
        }
        let proof = if chains.values().any(|chain| chain.base.is_some()) {
            let bytes = self
                .store
                .meta::<Vec<u8>>(super::checkpoint::RETAINED)?
                .ok_or(rs_pass_sync_proto::Error::Rollback)?;
            let proof = RetainedProof::from_cbor(&bytes)?;
            proof.verify(self.id(), &self.current_join()?, roster.as_ref())?;
            Some(proof)
        } else {
            None
        };
        Ok(Replica {
            conn,
            chains,
            own: self.author.device,
            restored,
            target: target.clone(),
            writer: self
                .my_role()?
                .is_some_and(rs_pass_sync_proto::membership::Role::writes),
            proof,
        })
    }
}

impl Replica {
    pub(super) fn exchange(
        &self,
        transport: &dyn Transport,
        auth: &dyn Authority,
    ) -> Result<Delivery> {
        let remote: BTreeSet<_> = transport.devices()?.into_iter().collect();
        let devices: BTreeSet<_> = self
            .chains
            .keys()
            .copied()
            .chain(remote.iter().copied())
            .collect();
        let mut result = Delivery::default();
        for device in devices {
            match self.exchange_chain(transport, auth, device, remote.contains(&device)) {
                Ok((head, read, pushed)) => {
                    result.pushed += pushed;
                    result.heads.insert(device, head);
                    if let Some(read) = read {
                        if device == self.own {
                            result.own = Some(read);
                        } else {
                            result.pulled.push(Pulled {
                                device,
                                read: Ok(read),
                            });
                        }
                    }
                }
                Err(e) if device == self.own => return Err(e),
                Err(e) => result.errors.push((device, e)),
            }
        }
        Ok(result)
    }

    fn exchange_chain(
        &self,
        transport: &dyn Transport,
        auth: &dyn Authority,
        device: DeviceId,
        exists: bool,
    ) -> Result<(Cursor, Option<LogRead>, usize)> {
        let chain = self.chains.get(&device);
        let mut seen = chain.map_or(Cursor::START, |c| c.seen);
        let local = chain.map_or(Cursor::START, |c| c.local);
        if !exists && seen != Cursor::START {
            return Err(rs_pass_sync_proto::Error::Rollback.into());
        }
        let mut read = if exists {
            let read = transport.read(device, auth, Some(&seen));
            match read {
                Err(rs_pass_sync_client::Error::Proto(rs_pass_sync_proto::Error::Pruned(base)))
                    if base.seq <= local.seq
                        && stored_cursor(&self.conn, device, base.seq)? == Some(base) =>
                {
                    seen = base;
                    Some(transport.read_anchored(device, auth, &seen)?)
                }
                other => Some(other?),
            }
        } else {
            None
        };
        if read.as_ref().is_some_and(|r| r.incomplete_tail) {
            return Err(rs_pass_sync_proto::Error::Format {
                what: "device log",
                reason: "incomplete frame".into(),
            }
            .into());
        }
        let mut remote = read.as_ref().map_or(Cursor::START, |r| r.cursor);
        if remote.seq > local.seq {
            let mut tail = read.take().ok_or(Error::Format)?;
            if seen.seq > local.seq {
                return Err(rs_pass_sync_proto::Error::Rollback.into());
            }
            // Remote may include history already received through a different transport.
            let overlap = usize::try_from(local.seq - seen.seq).map_err(|_| Error::Format)?;
            if overlap != 0 {
                let raw = tail.raw.get(overlap - 1).ok_or(Error::Format)?;
                if rs_pass_sync_proto::frame_cursor(raw, local.seq)? != local {
                    return Err(rs_pass_sync_proto::Error::Fork.into());
                }
                tail.frames.drain(..overlap);
                tail.raw.drain(..overlap);
            }
            if device == self.own {
                // Recovery uses signed record receipts across the full log.
                tail = transport.read(device, auth, None)?;
                super::log::check_prefix(&tail, local)?;
                return Ok((tail.cursor, Some(tail), 0));
            }
            return Ok((remote, Some(tail), 0));
        }
        if let Some(base) = chain.and_then(|c| c.base)
            && remote.seq < base.seq
        {
            if self.restored && remote.seq <= 1 {
                return Ok((remote, None, 0));
            }
            if remote.seq > 1 || (device != self.own && !self.writer) {
                return Err(rs_pass_sync_proto::Error::Pruned(base).into());
            }
            let proof = self
                .proof
                .as_ref()
                .ok_or(rs_pass_sync_proto::Error::Pruned(base))?;
            let first = self.original_first(device)?;
            transport.seed_retained(device, auth, base, &first, proof)?;
            remote = base;
        }
        if stored_cursor(&self.conn, device, remote.seq)? != Some(remote) {
            return Err(rs_pass_sync_proto::Error::Fork.into());
        }
        let Some(chain) = chain else {
            return Ok((remote, None, 0));
        };
        let end = chain.limit.map_or(local.seq, |n| n.min(local.seq));
        if self.restored || remote.seq >= end || (device != self.own && !self.writer) {
            return Ok((remote, None, 0));
        }
        let (head, pushed) = self.send_frames(transport, auth, chain, remote, end)?;
        Ok((head, None, pushed))
    }

    fn original_first(&self, device: DeviceId) -> Result<Vec<u8>> {
        Ok(self.conn.query_row(
            "SELECT frame FROM log_frames WHERE device_id=?1 AND seq=1",
            [device.as_bytes()],
            |r| r.get(0),
        )?)
    }

    fn send_frames(
        &self,
        transport: &dyn Transport,
        auth: &dyn Authority,
        chain: &Chain,
        mut cursor: Cursor,
        end: u64,
    ) -> Result<(Cursor, usize)> {
        let device = chain.cert.device_id;
        let mut pushed = 0;
        let first = self.original_first(device)?;
        while cursor.seq < end {
            let (frames, next) = frame_batch(&self.conn, device, cursor, end)?;
            let checked = continue_log(
                &first,
                &frames.concat(),
                auth,
                self.target.vault_id,
                device,
                &cursor,
            )?;
            if checked.cursor != next || checked.cert.as_ref() != Some(&chain.cert) {
                return Err(rs_pass_sync_proto::Error::Fork.into());
            }
            if device == self.own {
                transport.push(device, auth, &cursor, &frames)?;
                pushed += checked
                    .frames
                    .iter()
                    .filter(|f| f.record().is_some())
                    .count();
            } else {
                transport.forward(&chain.cert, auth, &cursor, &frames)?;
            }
            cursor = next;
        }
        Ok((cursor, pushed))
    }
}
