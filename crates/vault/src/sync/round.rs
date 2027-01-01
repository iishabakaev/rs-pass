//! One sync round split so network I/O runs without the vault: a caller that keeps the
//! vault behind a lock (desktop) holds it only for the local steps.
//!
//! [`Vault::sync_target`] → [`SyncTarget::fetch_join`] (network) → [`Vault::sync_prepare`] →
//! [`SyncRound::exchange`] (network) → [`Vault::sync_finish`]. [`Vault::sync_now`] runs them
//! in a row.

mod push;

use std::collections::BTreeMap;
use std::path::PathBuf;

use rs_pass_crypto::{SigningKey, VerifyingKey};
use rs_pass_model::{DeviceId, VaultId};
use rs_pass_sync_client::{FolderTransport, Login, Pulled, ServerTransport, Transport};
use rs_pass_sync_proto::membership::Roster;
use rs_pass_sync_proto::{Authority, Cursor, DeviceCert, JoinInfo, LogRead};

use super::checkpoint::{AckCandidate, Bootstrap};
use super::{LAST_SYNC, OWN_CURSOR, RESTORED, SyncReport};
use crate::store::set_meta;
use crate::{Error, Result, Vault};

/// Where the vault syncs. Cheap to get; no vault needed afterwards.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SyncTarget {
    place: Place,
    pub(super) generation: i64,
    pub(super) vault_id: VaultId,
}

#[derive(Clone, PartialEq, Eq)]
enum Place {
    Folder(PathBuf),
    Server(zeroize::Zeroizing<String>),
}

impl std::fmt::Debug for Place {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Folder(_) => "Folder(..)",
            Self::Server(_) => "Server(..)",
        })
    }
}

/// Own frames prepared for one push.
#[derive(Debug)]
pub(crate) struct Outgoing {
    pub(crate) start: Cursor,
    pub(crate) end: Cursor,
    pub(crate) frames: Vec<Vec<u8>>,
    pub(crate) records: usize,
    pub(crate) last_record: Option<i64>,
    pub(crate) revoked: Vec<DeviceId>,
    pub(crate) entries: Vec<[u8; 32]>,
    pub(crate) checkpoint: Option<rs_pass_sync_proto::CheckpointRef>,
}

#[derive(Debug)]
pub(crate) enum Auth {
    Key(VerifyingKey),
    Roster(Box<Roster>),
}

impl Auth {
    pub(crate) fn as_dyn(&self) -> &dyn Authority {
        match self {
            Self::Key(k) => k,
            Self::Roster(r) => r.as_ref(),
        }
    }

    pub(crate) fn roster(&self) -> Option<&Roster> {
        match self {
            Self::Key(_) => None,
            Self::Roster(roster) => Some(roster.as_ref()),
        }
    }
}

/// Everything the network step needs, detached from the vault.
#[derive(Debug)]
pub struct SyncRound {
    target: SyncTarget,
    replica: Option<super::mirror::Replica>,
    restore_pin: Option<Cursor>,
    publish: Option<JoinInfo>,
    receipt_join: Option<JoinInfo>,
    needs_ack: bool,
    outgoing: Option<Outgoing>,
    known: BTreeMap<DeviceId, Cursor>,
    bootstrapped: bool,
    auth: Auth,
    device: DeviceId,
    device_key: SigningKey,
    cert: DeviceCert,
    activity: Option<Vec<u8>>,
}

/// What the network step brought back.
#[derive(Debug)]
pub struct SyncFetched {
    target: SyncTarget,
    device: DeviceId,
    delivery: Option<super::mirror::Delivery>,
    restored: bool,
    outgoing: Option<Outgoing>,
    pushed: bool,
    /// The own log was ahead of this file: read in full to adopt.
    own_log: Option<LogRead>,
    pulled: Vec<Pulled>,
    ack: Option<AckCandidate>,
    recovery: Option<RetainedRecovery>,
    activity: crate::activity::shared::Exchange,
}

#[derive(Debug)]
struct RetainedRecovery {
    join: JoinInfo,
    checkpoint: Bootstrap,
    own: bool,
}

impl SyncFetched {
    /// Own log was ahead; another round pushes what is still missing.
    #[must_use]
    pub fn diverged(&self) -> bool {
        (self.delivery.is_none() && self.restored) || self.own_log.is_some()
    }
}

impl SyncTarget {
    /// Short stable name for selecting this transport in the UI and CLI.
    #[must_use]
    pub fn kind(&self) -> &'static str {
        match &self.place {
            Place::Folder(_) => "folder",
            Place::Server(_) => "server",
        }
    }

    pub(super) fn open(&self, vault: &Vault) -> Result<Box<dyn Transport>> {
        match &self.place {
            Place::Folder(path) => Ok(Box::new(FolderTransport::open(path, self.vault_id)?)),
            Place::Server(url) => Ok(Box::new(vault.server_session(url)?)),
        }
    }

    /// The join file (membership, revocations, key epoch), without a session.
    ///
    /// # Errors
    /// I/O or network errors (connect timeout 10 s, request 30 s).
    pub fn fetch_join(&self) -> Result<Option<JoinInfo>> {
        Ok(match &self.place {
            Place::Folder(f) => FolderTransport::open(f, self.vault_id)?.read_join()?,
            Place::Server(s) => ServerTransport::open(s, self.vault_id)?.read_join()?,
        })
    }
}

impl SyncRound {
    fn connect(&self) -> Result<Box<dyn Transport>> {
        let transport: Box<dyn Transport> = match &self.target.place {
            Place::Folder(f) => {
                let t = FolderTransport::open(f, self.target.vault_id)?;
                if let Some(join) = &self.publish {
                    t.replace_join(join)?;
                }
                Box::new(t)
            }
            Place::Server(s) => {
                let t = ServerTransport::open(s, self.target.vault_id)?;
                // Before the login: the server may learn this device's key from it.
                if let Some(join) = &self.publish {
                    t.replace_join(join)?;
                }
                let login = Login {
                    device_id: self.device,
                    device_key: &self.device_key,
                    cert: self.cert.clone(),
                };
                match t.log_in(&login) {
                    Ok(t) => Box::new(t),
                    Err(rs_pass_sync_client::Error::Revoked) => return Err(Error::Revoked),
                    Err(e) => return Err(e.into()),
                }
            }
        };
        Ok(transport)
    }

    fn load_ack(&self, transport: &dyn Transport) -> Option<AckCandidate> {
        let join = self.receipt_join.as_ref().filter(|_| self.needs_ack)?;
        AckCandidate::load(
            transport,
            self.auth.as_dyn(),
            self.auth.roster(),
            join,
            self.target.vault_id,
        )
    }

    /// Publish the join file if due, push own frames, read other devices' logs. Runs without
    /// the vault.
    ///
    /// # Errors
    /// [`Error::Revoked`] if the server refuses this device; I/O or network errors.
    pub fn exchange(self) -> Result<SyncFetched> {
        let transport = self.connect()?;
        let auth = self.auth.as_dyn();
        let activity = self.auth.roster().map_or_else(Default::default, |roster| {
            crate::activity::shared::exchange(
                transport.as_ref(),
                self.target.vault_id,
                roster,
                &self.cert,
                self.activity.as_deref(),
            )
        });
        let ack = self.load_ack(transport.as_ref());
        if let Some(replica) = &self.replica {
            match replica.exchange(transport.as_ref(), auth) {
                Ok(delivery) => {
                    return Ok(SyncFetched {
                        target: self.target,
                        device: self.device,
                        delivery: Some(delivery),
                        restored: self.restore_pin.is_some(),
                        pushed: false,
                        outgoing: None,
                        own_log: None,
                        pulled: Vec::new(),
                        ack,
                        recovery: None,
                        activity,
                    });
                }
                Err(Error::Proto(rs_pass_sync_proto::Error::Pruned(_)))
                    if self.restore_pin.is_some() => {}
                Err(error) => return Err(error),
            }
        }
        let (mut pushed, mut own_log, mut recovery) = (false, None, None);
        if let Some(pin) = self.restore_pin {
            if transport.devices()?.contains(&self.device) {
                (own_log, recovery) = self.read_own_for_recovery(transport.as_ref())?;
            } else if pin != Cursor::START {
                return Err(rs_pass_sync_proto::Error::Rollback.into());
            }
        } else if let Some(out) = &self.outgoing {
            match self.push_own(transport.as_ref(), out) {
                Ok(()) => pushed = true,
                Err(rs_pass_sync_client::Error::Diverged { .. }) => {
                    (own_log, recovery) = self.read_own_for_recovery(transport.as_ref())?;
                }
                Err(e) => return Err(e.into()),
            }
        }
        let pulled = if self.bootstrapped {
            super::checkpoint::pull_anchored(transport.as_ref(), self.device, auth, &self.known)?
        } else {
            transport.pull(self.device, auth, &self.known)?
        };
        let needs_base = pulled.iter().any(|p| {
            matches!(
                p.read,
                Err(rs_pass_sync_client::Error::Proto(
                    rs_pass_sync_proto::Error::Pruned(_)
                ))
            )
        });
        if needs_base && recovery.is_none() {
            recovery = self.load_recovery(transport.as_ref(), false);
        }
        let pulled = if let Some(seed) = &recovery {
            let mut known = self.known;
            for (device, cursor) in seed.checkpoint.cursors() {
                if known.get(&device).is_none_or(|old| old.seq < cursor.seq) {
                    known.insert(device, cursor);
                }
            }
            super::checkpoint::pull_anchored(transport.as_ref(), self.device, auth, &known)?
        } else {
            pulled
        };
        Ok(SyncFetched {
            target: self.target,
            device: self.device,
            delivery: None,
            restored: self.restore_pin.is_some(),
            outgoing: self.outgoing,
            pushed,
            own_log,
            pulled,
            ack,
            recovery,
            activity,
        })
    }

    fn load_recovery(&self, transport: &dyn Transport, own: bool) -> Option<RetainedRecovery> {
        let join = self.receipt_join.as_ref()?;
        let checkpoint =
            Bootstrap::load_retained(transport, join, self.auth.roster(), self.target.vault_id)
                .or_else(|| {
                    Bootstrap::load(
                        transport,
                        self.auth.as_dyn(),
                        self.auth.roster(),
                        join,
                        self.target.vault_id,
                    )
                })?;
        Some(RetainedRecovery {
            join: join.clone(),
            checkpoint,
            own,
        })
    }

    fn read_own_for_recovery(
        &self,
        transport: &dyn Transport,
    ) -> Result<(Option<LogRead>, Option<RetainedRecovery>)> {
        let auth = self.auth.as_dyn();
        let floor = match transport.read(self.device, auth, None) {
            Ok(read) => return Ok((Some(read), None)),
            Err(rs_pass_sync_client::Error::Proto(rs_pass_sync_proto::Error::Pruned(floor))) => {
                floor
            }
            Err(error) => return Err(error.into()),
        };
        let seed = self
            .load_recovery(transport, true)
            .ok_or(rs_pass_sync_proto::Error::Pruned(floor))?;
        let policy = seed.checkpoint.receipt_policy(&seed.join);
        let reference = policy.checkpoint.ok_or(Error::Format)?;
        let covered = seed
            .checkpoint
            .cursors()
            .get(&self.device)
            .copied()
            .ok_or(rs_pass_sync_proto::Error::Pruned(floor))?;
        if covered.seq < floor.seq
            || !policy.checkpoint_acks.iter().any(|ack| {
                ack.verify(self.target.vault_id, reference, &self.cert, auth)
                    .is_ok()
            })
        {
            return Err(rs_pass_sync_proto::Error::Pruned(floor).into());
        }
        let pin = self
            .restore_pin
            .or_else(|| self.outgoing.as_ref().map(|out| out.start))
            .unwrap_or(Cursor::START);
        if pin.seq == covered.seq && pin != covered {
            return Err(rs_pass_sync_proto::Error::Fork.into());
        }
        let anchor = if pin.seq > covered.seq { pin } else { covered };
        let read = transport.read_anchored(self.device, auth, &anchor)?;
        Ok((Some(read), Some(seed)))
    }
}

impl Vault {
    /// Attached folder or server.
    ///
    /// # Errors
    /// [`Error::NotAttached`]; storage errors.
    pub fn sync_target(&self) -> Result<SyncTarget> {
        self.sync_targets()?
            .into_iter()
            .next()
            .ok_or(Error::NotAttached)
    }

    /// Attached folder and server, each with independent delivery receipts.
    ///
    /// # Errors
    /// Storage errors.
    pub fn sync_targets(&self) -> Result<Vec<SyncTarget>> {
        let generation = self.sync_generation()?;
        let mut places = Vec::new();
        places.extend(self.sync_folder()?.map(Place::Folder));
        places.extend(
            self.sync_server()?
                .map(|url| Place::Server(zeroize::Zeroizing::new(url))),
        );
        Ok(places
            .into_iter()
            .map(|place| SyncTarget {
                place,
                generation,
                vault_id: self.id(),
            })
            .collect())
    }

    /// Take in the fetched join file, then prepare this round's push and reads.
    ///
    /// # Errors
    /// [`Error::FolderMismatch`] for a join file of other keys; key epoch conflicts; storage.
    pub fn sync_prepare(&mut self, join: Option<&JoinInfo>) -> Result<SyncRound> {
        self.sync_prepare_at(&self.sync_target()?, join)
    }

    /// Prepare a round for one configured folder or relay.
    ///
    /// # Errors
    /// As [`Self::sync_prepare`], or [`Error::NotAttached`] if the target changed.
    pub fn sync_prepare_at(
        &mut self,
        target: &SyncTarget,
        join: Option<&JoinInfo>,
    ) -> Result<SyncRound> {
        if !self.sync_targets()?.contains(target) {
            return Err(Error::NotAttached);
        }
        self.check_session_header()?;
        let mut receipt_join = None;
        let mut needs_ack = false;
        let publish = match join {
            Some(j) => {
                let publish = self.absorb_join(j)?;
                let mut keep = publish.clone().unwrap_or_else(|| j.clone());
                self.merge_acks(&mut keep)?;
                needs_ack = self.needs_ack(keep.checkpoint)?;
                receipt_join = Some(keep.clone());
                set_meta(self.store.conn(), super::JOIN, &keep.to_cbor()?)?;
                (publish.is_some() || keep.checkpoint_acks != j.checkpoint_acks).then_some(keep)
            }
            None if self.mirroring()? => return Err(Error::FolderMismatch),
            None => None,
        };
        let auth = match self.roster()? {
            Some(r) => Auth::Roster(Box::new(r)),
            None => Auth::Key(*self.user.signing()),
        };
        let restore_pin = if self.store.meta::<bool>(RESTORED)?.unwrap_or(false) {
            Some(self.cursor(OWN_CURSOR)?.unwrap_or(Cursor::START))
        } else {
            None
        };
        let mirrored = self.mirroring()?;
        let mut outgoing = if restore_pin.is_none() {
            self.outgoing()?
        } else {
            None
        };
        let replica = if mirrored {
            if let Some(out) = outgoing.take() {
                self.pushed(&out)?;
            }
            Some(self.replica(target, restore_pin.is_some())?)
        } else {
            None
        };
        let activity = self.activity_outgoing(auth.roster());
        Ok(SyncRound {
            activity,
            replica,
            restore_pin,
            target: target.clone(),
            publish,
            receipt_join,
            needs_ack,
            outgoing,
            known: self.known_cursors()?,
            bootstrapped: self
                .store
                .meta(super::checkpoint::BOOTSTRAPPED)?
                .unwrap_or(false),
            auth,
            device: self.author.device,
            device_key: self.keys.device.duplicate(),
            cert: self.own_cert()?,
        })
    }

    /// Record the push, adopt an own log that was ahead, merge what was read.
    ///
    /// # Errors
    /// [`Error::Revoked`], [`Error::NotMember`], [`Error::Rekeyed`], key epoch conflicts;
    /// storage errors. Problems with another device's log go to [`SyncReport::errors`].
    pub fn sync_finish(&mut self, fetched: SyncFetched) -> Result<SyncReport> {
        if fetched.device != self.author.device || !self.sync_targets()?.contains(&fetched.target) {
            return Err(Error::NotAttached);
        }
        self.check_session_header()?;
        let mut report = SyncReport {
            exchanged: true,
            ..SyncReport::default()
        };
        if let (true, Some(out)) = (fetched.pushed, &fetched.outgoing) {
            report.pushed = self.pushed(out)?;
        }
        if let Some(seed) = &fetched.recovery {
            if seed.own {
                let own = fetched.own_log.as_ref().ok_or(Error::Format)?;
                self.recover_own_suffix(&seed.checkpoint, &seed.join, own)?;
            } else {
                self.recover_checkpoint(&seed.checkpoint, &seed.join)?;
            }
        } else if let Some(read) = &fetched.own_log {
            self.recover_from(read)?;
        }
        if let Some(delivery) = fetched.delivery {
            report.pushed += delivery.pushed;
            if let Some(read) = delivery.own {
                self.recover_from(&read)?;
            }
            self.merge_pulled(delivery.pulled, &mut report)?;
            report.errors.extend(delivery.errors);
            for (device, head) in delivery.heads {
                if !report.errors.iter().any(|(d, _)| *d == device) {
                    self.confirm_delivery(&fetched.target, device, head)?;
                }
            }
        } else {
            self.merge_pulled(fetched.pulled, &mut report)?;
        }
        if fetched.restored {
            self.checked_recovery_source(match fetched.target.place {
                Place::Folder(_) => 1,
                Place::Server(_) => 2,
            })?;
        }
        self.adopt_roster()?;
        self.save_head()?;
        if report.errors.is_empty()
            && let Some(ack) = &fetched.ack
        {
            self.commit_ack(ack)?;
        }
        self.accept_activity(fetched.activity);
        set_meta(self.store.conn(), LAST_SYNC, &crate::session::now().0)?;
        Ok(report)
    }
}

impl SyncReport {
    pub(super) fn collect_transport(
        &mut self,
        kind: &'static str,
        step: Result<Self>,
        multiple: bool,
    ) -> Result<()> {
        match step {
            Ok(report) => self.absorb(report),
            Err(
                e @ (Error::Revoked | Error::Rekeyed | Error::NotMember | Error::KeyEpochConflict),
            ) => return Err(e),
            Err(e) if multiple => self.transport_errors.push((kind, e)),
            Err(e) => return Err(e),
        }
        Ok(())
    }

    /// Add a later round's counts.
    pub fn absorb(&mut self, other: Self) {
        self.pushed += other.pushed;
        self.pulled += other.pulled;
        self.merged += other.merged;
        self.refused_frames += other.refused_frames;
        self.unreachable_peers += other.unreachable_peers;
        self.exchanged |= other.exchanged;
        self.conflicts.extend(other.conflicts);
        self.errors.extend(other.errors);
        self.transport_errors.extend(other.transport_errors);
    }
}
