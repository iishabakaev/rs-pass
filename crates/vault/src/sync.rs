//! Sync over a shared folder or a sync server: attach, join, push own records, pull and
//! merge others' (`docs/tech/sync.md` § Folder transport, § Server transport, § Field clocks
//! and merge). One transport per vault.

mod apply;
pub(crate) mod checkpoint;
mod detach;
pub use detach::SyncMethod;
pub(crate) mod history;
mod join;
mod log;
mod mirror;
mod pull;
mod revoke;
pub(crate) mod round;
mod route;
pub use round::{SyncFetched, SyncRound, SyncTarget};
pub(crate) mod shared;
mod usage;
pub use usage::SyncServerTransport;

use std::path::{Path, PathBuf};

use rs_pass_model::{DeviceId, Hlc, ItemId, Timestamp, VaultId};
use rs_pass_sync_client::{FolderTransport, Login, ServerTransport, Transport};
use rs_pass_sync_proto::DeviceCert;
use secrecy::SecretString;

use crate::{Error, Result, Vault};

pub(crate) const FOLDER: &str = "sync.folder";
pub(crate) const SERVER: &str = "sync.server";
/// P2P settings (`p2p.rs`, feature `p2p`).
pub(crate) const P2P: &str = "sync.p2p";
/// A restored vault must recover its own published log before appending frames.
pub(crate) const RESTORED: &str = "sync.restored";
/// Newest join file known here, served to peers.
pub(crate) const JOIN: &str = "sync.join";
pub(crate) const OWN_CURSOR: &str = "sync.own_cursor";
pub(crate) const PUSHED: &str = "sync.pushed_seq";
/// Unix ms of this device's last successful sync.
pub(crate) const LAST_SYNC: &str = "sync.last_ok";

pub(crate) fn cursor_key(device: DeviceId) -> String {
    format!("sync.cursor.{device}")
}

/// Same field edited concurrently on two devices; the later write was kept and the other
/// version is in the item's history at `displaced_hlc` / `displaced_device`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SyncConflict {
    pub item: ItemId,
    /// Password, TOTP, notes or another secret field: worth asking the user.
    pub secret: bool,
    pub displaced_hlc: Hlc,
    pub displaced_device: DeviceId,
}

/// Outcome of [`Vault::sync_now`].
#[derive(Debug, Default)]
pub struct SyncReport {
    /// Own records written to the folder.
    pub pushed: usize,
    /// Records received from other devices (new ones only).
    pub pulled: usize,
    /// Items whose merged state needed a new local record.
    pub merged: usize,
    pub conflicts: Vec<SyncConflict>,
    /// Logs refused this round (bad signature, rollback, fork, I/O); their cursor stays.
    pub errors: Vec<(DeviceId, Error)>,
    /// Unavailable or refused destinations when another transport can still sync.
    pub transport_errors: Vec<(&'static str, Error)>,
    /// Frames of revoked devices beyond their accepted point, not applied.
    pub refused_frames: usize,
    /// P2P: peers not reached or that refused this device.
    pub unreachable_peers: usize,
    /// The round reached the other side: folder or server read; P2P: at least one peer
    /// reached. Expired trash is purged only after such a round.
    pub exchanged: bool,
}

/// Entry of [`Vault::devices`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceInfo {
    pub id: DeviceId,
    pub name: Option<String>,
    pub platform: Option<String>,
    /// Certificate creation time.
    pub added: Timestamp,
    /// Newest record by this device known here; for this device also its last successful
    /// sync.
    pub last_seen: Option<Timestamp>,
    pub current: bool,
    /// Revoked: its later changes are not accepted.
    pub revoked: bool,
}

fn utf8(path: &Path) -> Result<&str> {
    path.to_str().ok_or_else(|| {
        Error::Sync(rs_pass_sync_client::Error::Io {
            op: "use folder path",
            source: std::io::Error::other("path is not UTF-8"),
        })
    })
}

/// `folder` is the shared folder or one vault directory inside it.
fn locate(folder: &Path) -> Result<(PathBuf, VaultId)> {
    if let Some(selected) = FolderTransport::selected_vault(folder)? {
        return Ok(selected);
    }
    match FolderTransport::vaults(folder)?.as_slice() {
        [id] => Ok((folder.to_path_buf(), *id)),
        other => Err(Error::FolderVaults(other.len())),
    }
}

impl Vault {
    /// Pin the next edit to a future logical clock for deterministic conflict fixtures.
    #[cfg(feature = "test-util")]
    pub fn set_sync_clock_for_tests(&mut self, clock: Hlc) {
        self.clock = clock;
    }

    /// Use `folder` (iCloud Drive, Syncthing, Dropbox, ...) for sync: writes `vault.join` or
    /// checks that an existing one belongs to this vault.
    ///
    /// # Errors
    /// [`Error::FolderMismatch`] if the folder holds another vault under this id; I/O errors.
    /// [`Error::AlreadyAttached`] if a different folder is attached
    /// ([`Vault::sync_detach`] first).
    pub fn sync_attach(&mut self, folder: &Path) -> Result<()> {
        let generation = self.sync_generation()?;
        let existing = self.sync_folder()?;
        if existing.as_deref().is_some_and(|f| f != folder) {
            return Err(Error::AlreadyAttached);
        }
        let additional = existing.is_none() && self.syncs()?;
        if additional {
            self.prepare_second_transport()?;
        }
        self.publish_join(&FolderTransport::open(folder, self.id())?)?;
        self.configure_transport(SyncMethod::Folder, &utf8(folder)?, additional, generation)
    }

    /// Use a sync server (`https://…`, `docs/product/server.md`): publishes the join file,
    /// with `registration` if the server requires a token for new vaults.
    ///
    /// # Errors
    /// [`Error::AlreadyAttached`] if a different server is attached
    /// ([`Vault::sync_detach`] first); [`Error::FolderMismatch`]
    /// if the server holds another vault under this id; network errors.
    pub fn sync_attach_server(
        &mut self,
        server: &str,
        registration: Option<SecretString>,
    ) -> Result<()> {
        let generation = self.sync_generation()?;
        let existing = self.sync_server()?;
        if existing.as_deref().is_some_and(|s| s != server) {
            return Err(Error::AlreadyAttached);
        }
        let transport = ServerTransport::open(server, self.id())?.with_registration(registration);
        let additional = existing.is_none() && self.syncs()?;
        if additional {
            self.prepare_second_transport()?;
        }
        self.publish_join(&transport)?;
        self.batch(|v| {
            v.check_session_header()?;
            v.store_local(SERVER, server.as_bytes())?;
            v.configure_transport(SyncMethod::Server, &route::LOCAL, additional, generation)
        })
    }

    /// Transport of the attached folder or server, logged in.
    pub(super) fn open_transport(&self) -> Result<Option<Box<dyn Transport>>> {
        self.sync_targets()?
            .first()
            .map(|target| target.open(self))
            .transpose()
    }

    /// Logged-in session with `server` as this device.
    pub(crate) fn server_session(&self, server: &str) -> Result<ServerTransport> {
        let login = Login {
            device_id: self.author.device,
            device_key: &self.keys.device,
            cert: self.own_cert()?,
        };
        match ServerTransport::open(server, self.id())?.log_in(&login) {
            Ok(t) => Ok(t),
            Err(rs_pass_sync_client::Error::Revoked) => Err(Error::Revoked),
            Err(e) => Err(e.into()),
        }
    }

    /// Whether this vault syncs with peers (P2P mode).
    pub(crate) fn p2p_mode(&self) -> Result<bool> {
        Ok(self.store.meta::<Vec<u8>>(P2P)?.is_some())
    }

    /// Whether a folder, a server or peers are attached (P2P also where this build cannot
    /// reach them).
    ///
    /// # Errors
    /// Storage errors.
    pub fn syncs(&self) -> Result<bool> {
        Ok(self.sync_folder()?.is_some() || self.sync_server()?.is_some() || self.p2p_mode()?)
    }

    /// Whether this vault is reconciling previously published history before signing edits.
    ///
    /// # Errors
    /// Storage errors.
    pub fn sync_recovering(&self) -> Result<bool> {
        Ok(self.store.meta::<bool>(RESTORED)?.unwrap_or(false))
    }

    /// Attached shared folder, if any.
    ///
    /// # Errors
    /// Storage errors.
    pub fn sync_folder(&self) -> Result<Option<PathBuf>> {
        Ok(self.store.meta::<String>(FOLDER)?.map(PathBuf::from))
    }

    /// Push own new records, then pull, verify and merge other devices' records.
    ///
    /// # Errors
    /// [`Error::NotAttached`]; errors of the own log or local storage. Problems with another
    /// device's log go to [`SyncReport::errors`].
    pub fn sync_now(&mut self) -> Result<SyncReport> {
        #[cfg(feature = "p2p")]
        let direct = Self::direct_round;
        #[cfg(not(feature = "p2p"))]
        let direct = |_: &mut Self| Err(Error::NotAttached);
        self.sync_cycle(direct)
    }

    /// Sync all attached destinations using an already running Direct endpoint.
    ///
    /// # Errors
    /// As [`Self::sync_now`].
    #[cfg(feature = "p2p")]
    pub fn sync_now_with_node(&mut self, node: &rs_pass_sync_p2p::Node) -> Result<SyncReport> {
        self.sync_cycle(|v| v.sync_with_node(node))
    }

    fn sync_cycle(
        &mut self,
        direct_round: impl FnOnce(&mut Self) -> Result<SyncReport>,
    ) -> Result<SyncReport> {
        let targets = self.sync_targets()?;
        let direct = self.p2p_mode()?;
        if targets.is_empty() && !direct {
            return Err(Error::NotAttached);
        }
        let multiple = targets.len() + usize::from(direct) > 1;
        let recovering = self.sync_recovering()?;
        let mut report = SyncReport::default();
        for target in &targets {
            let step = self.sync_at(target);
            report.collect_transport(target.kind(), step, multiple)?;
        }
        if direct {
            let step = direct_round(self);
            report.collect_transport("p2p", step, multiple)?;
        }
        // A later source may have delivered history needed at an earlier one, or confirmed
        // the restored own log. Retry successful destinations only, once.
        if multiple && (recovering || report.pulled > 0 || report.merged > 0) {
            for target in &targets {
                if !report
                    .transport_errors
                    .iter()
                    .any(|(kind, _)| *kind == target.kind())
                {
                    let step = self.sync_at(target);
                    report.collect_transport(target.kind(), step, true)?;
                }
            }
        }
        self.log_round(&report);
        Ok(report)
    }

    fn sync_at(&mut self, target: &SyncTarget) -> Result<SyncReport> {
        let mut report = SyncReport::default();
        for _ in 0..2 {
            let join = target.fetch_join()?;
            let round = self.sync_prepare_at(target, join.as_ref())?;
            let fetched = round.exchange()?;
            let again = fetched.diverged();
            report.absorb(self.sync_finish(fetched)?);
            if !again {
                break;
            }
        }
        if target.kind() == "server" {
            let escrow = self
                .prepare_escrow_refresh()
                .and_then(|refresh| refresh.map_or(Ok(()), crate::sharing::EscrowRefresh::publish));
            if let Err(error) = escrow {
                report.transport_errors.push(("escrow", error));
            }
        }
        Ok(report)
    }

    #[cfg(feature = "p2p")]
    fn direct_round(&mut self) -> Result<SyncReport> {
        let source = crate::p2p::VaultSource::new();
        let node = self.start_p2p_node(&source)?;
        let report = self.sync_with_node(&node);
        node.shutdown();
        report
    }

    fn log_round(&self, report: &SyncReport) {
        let vault = self.author.vault;
        for (device, error) in &report.errors {
            let cause = crate::members::operation_log::cause(error);
            tracing::warn!(%vault, %device, cause, "device log refused");
        }
        tracing::debug!(
            %vault,
            pushed = report.pushed,
            pulled = report.pulled,
            merged = report.merged,
            conflicts = report.conflicts.len(),
            "synced"
        );
    }

    /// Certified devices of this vault known locally.
    ///
    /// # Errors
    /// Storage errors.
    pub fn devices(&self) -> Result<Vec<DeviceInfo>> {
        let revoked = self.revocations()?;
        let seen = self.store.last_seen()?;
        let last_sync: Option<i64> = self.store.meta(LAST_SYNC)?;
        let mut out = Vec::new();
        for row in self.store.devices()? {
            let Ok(cert) = DeviceCert::from_cbor(&row.cert) else {
                continue;
            };
            if self.devices.get(&row.id) != Some(&cert.device_key) {
                continue;
            }
            let last_seen = seen
                .get(&row.id)
                .map(|ms| Timestamp(i64::try_from(*ms).unwrap_or(i64::MAX)));
            let current = row.id == self.author.device;
            let last_seen = match last_sync.filter(|_| current) {
                Some(ms) => last_seen.max(Some(Timestamp(ms))),
                None => last_seen,
            };
            out.push(DeviceInfo {
                id: row.id,
                name: cert.name,
                platform: cert.platform,
                added: cert.created,
                last_seen,
                current,
                revoked: revoked.contains_key(&row.id),
            });
        }
        out.sort_by_key(|d| d.added);
        Ok(out)
    }
}
