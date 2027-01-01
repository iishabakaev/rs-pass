//! One P2P sync round split so network I/O runs without the vault: [`Vault::p2p_prepare`] →
//! [`P2pRound::exchange`] (network) → [`Vault::p2p_finish`].

use std::collections::BTreeMap;

use rs_pass_model::{DeviceId, VaultId};
use rs_pass_sync_p2p::{Node, PeerAddr};
use rs_pass_sync_proto::{CheckpointRef, Cursor, DeviceCert, JoinInfo};

use crate::store::set_meta;
use crate::sync::checkpoint::{AckCandidate, BOOTSTRAPPED, Bootstrap};
use crate::sync::round::Auth;
use crate::sync::{JOIN, LAST_SYNC, OWN_CURSOR, RESTORED};
use crate::{Error, Result, SyncReport, Vault};

impl Vault {
    /// One P2P sync round through `node`: own frames committed locally (peers pull them),
    /// the newest join file from a peer, other devices' logs pulled from the peer with most
    /// of each. [`Vault::p2p_prepare`] + [`P2pRound::exchange`] + [`Vault::p2p_finish`].
    ///
    /// # Errors
    /// [`Error::NotAttached`] unless in P2P mode; as [`Vault::sync_now`].
    pub fn sync_with_node(&mut self, node: &Node) -> Result<SyncReport> {
        let round = self.p2p_prepare()?;
        let fetched = round.exchange(node)?;
        self.p2p_finish(fetched)
    }

    /// Local step before a P2P exchange: commit own frames, snapshot peers, cursors and
    /// who certifies devices. The exchange then runs without the vault (desktop lock).
    ///
    /// # Errors
    /// [`Error::NotAttached`] unless in P2P mode; storage errors.
    pub fn p2p_prepare(&mut self) -> Result<P2pRound> {
        if !self.p2p_mode()? {
            return Err(Error::NotAttached);
        }
        let restored = self.store.meta::<bool>(RESTORED)?.unwrap_or(false);
        let mut known = self.known_cursors()?;
        let fresh = !restored
            && known.is_empty()
            && self.cursor(OWN_CURSOR)?.is_none()
            && self.pending_frames()? == 1;
        if self.store.meta::<bool>(BOOTSTRAPPED)?.unwrap_or(false) {
            self.fill_sparse_logs(&mut known)?;
        }
        // A restored file is behind its own log on the peers: appending now would fork it.
        let pushed = match self.outgoing()? {
            Some(out) if !restored => self.pushed(&out)?,
            _ => 0,
        };
        let join = self.current_join()?;
        let acknowledged = if self.needs_ack(join.checkpoint)? {
            None
        } else {
            join.checkpoint
        };
        set_meta(self.store.conn(), JOIN, &join.to_cbor()?)?;
        let auth = match self.roster()? {
            Some(r) => Auth::Roster(Box::new(r)),
            None => Auth::Key(*self.user.signing()),
        };
        Ok(P2pRound {
            generation: self.sync_generation()?,
            vault: self.id(),
            own: self.author.device,
            peers: self.dial_list()?,
            known,
            seed: fresh.then_some(join),
            acknowledged,
            own_cert: self.own_cert()?,
            own_pin: self.cursor(OWN_CURSOR)?.unwrap_or(Cursor::START),
            auth,
            pushed,
            restored: restored
                && self
                    .store
                    .meta::<u8>(crate::sync::history::RECOVERY)?
                    .is_none_or(|mask| mask & 4 != 0),
        })
    }

    /// Local step after [`P2pRound::exchange`]: take in the join file and the pulled logs.
    ///
    /// # Errors
    /// As [`Vault::sync_finish`].
    pub fn p2p_finish(&mut self, fetched: P2pFetched) -> Result<SyncReport> {
        if !self.p2p_mode()? || self.sync_generation()? != fetched.generation {
            return Err(Error::NotAttached);
        }
        if let Some(join) = &fetched.join {
            let publish = self.absorb_join(join)?;
            let mut keep = publish.unwrap_or_else(|| join.clone());
            self.merge_acks(&mut keep)?;
            set_meta(self.store.conn(), JOIN, &keep.to_cbor()?)?;
            if let Some(bootstrap) = &fetched.bootstrap {
                let local = self.current_join()?;
                if local.epoch != join.epoch
                    || local.entries != join.entries
                    || local.revocations != join.revocations
                {
                    return Err(rs_pass_sync_proto::Error::Rollback.into());
                }
                self.install_checkpoint(bootstrap, join)?;
            }
        }
        self.remember_observed_peers(&fetched.observed)?;
        if fetched.reached > 0 {
            set_meta(
                self.store.conn(),
                crate::sync::history::DIRECT_CONTACT,
                &true,
            )?;
        }
        let mut report = SyncReport {
            pushed: fetched.pushed,
            unreachable_peers: fetched.unreachable,
            exchanged: fetched.reached > 0,
            ..SyncReport::default()
        };
        let own = self.author.device;
        let (mine, pulled): (Vec<_>, Vec<_>) =
            fetched.pulled.into_iter().partition(|p| p.device == own);
        if let Some(own_log) = mine.into_iter().next() {
            let read = own_log.read?;
            self.batch(|v| {
                if fetched.own_pruned {
                    let snapshot = fetched.recovery.as_ref().ok_or(Error::Format)?;
                    let join = fetched.join.as_ref().ok_or(Error::Format)?;
                    v.recover_own_suffix(snapshot, join, &read)?;
                } else {
                    v.recover_from(&read)?;
                }
                v.checked_recovery_source(4)?;
                Ok(())
            })?;
        }
        if !fetched.own_pruned
            && let Some(recovery) = &fetched.recovery
        {
            self.recover_checkpoint(recovery, fetched.join.as_ref().ok_or(Error::Format)?)?;
        }
        self.merge_pulled(pulled, &mut report)?;
        self.adopt_roster()?;
        self.accept_activity(fetched.activity);
        if report.exchanged {
            let roster = self.roster()?;
            self.activity_outgoing(roster.as_ref());
        }
        if report.errors.is_empty()
            && let Some(ack) = &fetched.ack
        {
            self.commit_ack(ack)?;
        }
        let join = self.current_join()?;
        set_meta(self.store.conn(), JOIN, &join.to_cbor()?)?;
        self.save_head()?;
        set_meta(self.store.conn(), LAST_SYNC, &crate::session::now().0)?;
        Ok(report)
    }

    /// A Direct join can apply the snapshot before downloading old revisions. Fetch missing
    /// prefixes in later rounds so this device can also serve the original logs.
    fn fill_sparse_logs(&self, known: &mut BTreeMap<DeviceId, Cursor>) -> Result<()> {
        let mut first = self.store.conn().prepare_cached(
            "SELECT EXISTS(SELECT 1 FROM log_frames WHERE device_id=?1 AND seq=1)",
        )?;
        let mut missing = Vec::new();
        for device in known.keys() {
            if !first.query_row([device.as_bytes()], |r| r.get::<_, bool>(0))? {
                missing.push(*device);
            }
        }
        for device in missing {
            known.remove(&device);
        }
        Ok(())
    }
}

/// Snapshot for one P2P exchange; `Send`, needs no vault.
#[derive(Debug)]
pub struct P2pRound {
    generation: i64,
    vault: VaultId,
    own: DeviceId,
    peers: Vec<PeerAddr>,
    known: BTreeMap<DeviceId, Cursor>,
    seed: Option<JoinInfo>,
    acknowledged: Option<CheckpointRef>,
    own_cert: DeviceCert,
    own_pin: Cursor,
    auth: Auth,
    pushed: usize,
    /// Restored from a backup: pull the own log too ([`Vault::p2p_finish`] adopts it).
    restored: bool,
}

/// What a P2P exchange brought back.
#[derive(Debug)]
pub struct P2pFetched {
    activity: crate::activity::shared::Exchange,
    generation: i64,
    join: Option<JoinInfo>,
    bootstrap: Option<Bootstrap>,
    ack: Option<AckCandidate>,
    recovery: Option<Bootstrap>,
    own_pruned: bool,
    pulled: Vec<rs_pass_sync_client::Pulled>,
    unreachable: usize,
    reached: usize,
    pushed: usize,
    /// Peers the node saw on authenticated connections (`Node::observed_peers`).
    observed: Vec<PeerAddr>,
}

// The network step runs on another thread than the local steps.
const _: () = {
    const fn send<T: Send>() {}
    send::<P2pRound>();
    send::<P2pFetched>();
};

impl P2pRound {
    /// Network step: join file and logs from the reachable peers (dialled at once, 5 s per
    /// peer at most). Runs without the vault.
    ///
    /// # Errors
    /// Peer protocol errors.
    pub fn exchange(mut self, node: &Node) -> Result<P2pFetched> {
        use rs_pass_sync_client::Transport as _;
        let transport = node.transport(self.vault, std::mem::take(&mut self.peers));
        let join = transport.read_join()?;
        let ack = join
            .as_ref()
            .filter(|j| j.checkpoint != self.acknowledged)
            .and_then(|j| {
                let roster = match &self.auth {
                    Auth::Key(_) => None,
                    Auth::Roster(roster) => Some(roster.as_ref()),
                };
                AckCandidate::load(&transport, self.auth.as_dyn(), roster, j, self.vault)
            });
        let bootstrap = self
            .seed
            .as_ref()
            .zip(join.as_ref())
            .and_then(|(seed, join)| {
                if seed.epoch != join.epoch
                    || seed.entries != join.entries
                    || !seed
                        .revocations
                        .iter()
                        .all(|r| join.revocations.contains(r))
                {
                    return None;
                }
                let roster = match &self.auth {
                    Auth::Key(key) => {
                        join.verify(key).ok()?;
                        None
                    }
                    Auth::Roster(roster) => {
                        use crate::sync::shared::{JoinTrust, trust_join};
                        if trust_join(join, roster).ok()? != JoinTrust::Current {
                            return None;
                        }
                        Some(roster.as_ref())
                    }
                };
                Bootstrap::load_retained(&transport, join, roster, self.vault).or_else(|| {
                    Bootstrap::load(&transport, self.auth.as_dyn(), roster, join, self.vault)
                })
            });
        // `pull` skips the device it is given; a restored device reads its own log too.
        let skip = if self.restored {
            DeviceId::from_bytes([0; 16])
        } else {
            self.own
        };
        let anchors = bootstrap.as_ref().map(Bootstrap::cursors);
        let mut pulled = if let Some(anchors) = &anchors {
            crate::sync::checkpoint::pull_anchored(&transport, skip, self.auth.as_dyn(), anchors)?
        } else {
            transport.pull(skip, self.auth.as_dyn(), &self.known)?
        };
        let mut recovery = None;
        let mut own_pruned = false;
        if bootstrap.is_none()
            && let Some(join) = &join
        {
            (recovery, own_pruned) = self.pruned_recovery(&transport, join, &pulled)?;
            if let Some(snapshot) = &recovery {
                let mut known = self.known.clone();
                for (device, cursor) in snapshot.cursors() {
                    let old = if device == self.own {
                        self.own_pin
                    } else {
                        known.get(&device).copied().unwrap_or(Cursor::START)
                    };
                    if old.seq == cursor.seq && old != cursor {
                        return Err(rs_pass_sync_proto::Error::Fork.into());
                    }
                    known.insert(device, if old.seq > cursor.seq { old } else { cursor });
                }
                pulled = crate::sync::checkpoint::pull_anchored(
                    &transport,
                    skip,
                    self.auth.as_dyn(),
                    &known,
                )?;
            }
        }
        let activity = self.auth.roster().map_or_else(Default::default, |roster| {
            crate::activity::shared::exchange(&transport, self.vault, roster, &self.own_cert, None)
        });
        Ok(P2pFetched {
            activity,
            generation: self.generation,
            join,
            bootstrap,
            ack,
            recovery,
            own_pruned,
            pulled,
            unreachable: transport.unreachable(),
            reached: transport.reached(),
            pushed: self.pushed,
            observed: node.observed_peers(),
        })
    }

    fn pruned_recovery(
        &self,
        transport: &dyn rs_pass_sync_client::Transport,
        join: &JoinInfo,
        pulled: &[rs_pass_sync_client::Pulled],
    ) -> Result<(Option<Bootstrap>, bool)> {
        use rs_pass_sync_client::Error as ClientError;
        use rs_pass_sync_proto::Error as ProtocolError;
        let pruned: Vec<_> = pulled
            .iter()
            .filter_map(|pull| match &pull.read {
                Err(ClientError::Proto(ProtocolError::Pruned(floor))) => {
                    Some((pull.device, *floor))
                }
                _ => None,
            })
            .collect();
        if pruned.is_empty() {
            return Ok((None, false));
        }
        let auth = self.auth.as_dyn();
        match &self.auth {
            Auth::Key(key) => join.verify(key)?,
            Auth::Roster(roster) => {
                if crate::sync::shared::trust_join(join, roster)?
                    != crate::sync::shared::JoinTrust::Current
                {
                    return Err(Error::FolderMismatch);
                }
            }
        }
        let Some(snapshot) =
            Bootstrap::load_retained(transport, join, self.auth.roster(), self.vault)
                .or_else(|| Bootstrap::load(transport, auth, self.auth.roster(), join, self.vault))
        else {
            return Ok((None, false));
        };
        let covered = snapshot.cursors();
        if pruned
            .iter()
            .any(|(id, floor)| covered.get(id).is_none_or(|cut| cut.seq < floor.seq))
        {
            return Ok((None, false));
        }
        let own = pruned.iter().find(|(id, _)| *id == self.own);
        if let Some((_, floor)) = own {
            let policy = snapshot.receipt_policy(join);
            let reference = policy.checkpoint.ok_or(Error::Format)?;
            if !policy.checkpoint_acks.iter().any(|ack| {
                ack.verify(self.vault, reference, &self.own_cert, auth)
                    .is_ok()
            }) {
                return Err(ProtocolError::Pruned(*floor).into());
            }
        }
        Ok((Some(snapshot), own.is_some()))
    }
}
