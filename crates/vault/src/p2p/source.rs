//! Serving stored logs to peers (`docs/tech/sync.md` § P2P transport).

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex, RwLock};

use rs_pass_model::{DeviceId, VaultId};
use rs_pass_sync_p2p::LogSource;
use rs_pass_sync_proto::server::{DeviceHead, Head, Heads, LogChunk};
use rusqlite::{Connection, OpenFlags, OptionalExtension, params};

use crate::sync::JOIN;
use crate::{Error, Result, Vault};

/// Serves the stored logs of unlocked vaults to their other devices, through a read-only
/// connection of its own, so serving does not need the vault (or its lock).
#[derive(Debug, Default)]
pub struct VaultSource {
    vaults: RwLock<HashMap<VaultId, Served>>,
}

#[derive(Debug)]
struct Served {
    conn: Mutex<Connection>,
    allowed: HashSet<[u8; 32]>,
    own: Option<DeviceId>,
    path: std::path::PathBuf,
    activity_roster: Option<rs_pass_sync_proto::membership::Roster>,
    activity_owners: HashSet<[u8; 32]>,
}

impl VaultSource {
    #[must_use]
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    /// Serve `vault` (or refresh its allowed devices, e.g. after a sync or revoke).
    ///
    /// # Errors
    /// Storage errors.
    pub fn serve(&self, vault: &Vault) -> Result<()> {
        vault.check_travel()?;
        let conn =
            Connection::open_with_flags(vault.store.path(), OpenFlags::SQLITE_OPEN_READ_ONLY)?;
        conn.busy_timeout(std::time::Duration::from_secs(5))?;
        let allowed = vault.p2p_allowed()?;
        let activity_roster = vault.roster()?;
        let mut activity_owners = HashSet::new();
        if let Some(roster) = &activity_roster {
            for row in vault.store.devices()? {
                let Ok(cert) = rs_pass_sync_proto::DeviceCert::from_cbor(&row.cert) else {
                    continue;
                };
                let key = cert.device_key.to_bytes();
                if allowed.contains(&key)
                    && rs_pass_sync_proto::activity::ActivityPacket::actor(&cert, roster)
                        .is_ok_and(|member| member.role == crate::Role::Owner)
                {
                    activity_owners.insert(key);
                }
            }
        }
        let served = Served {
            conn: Mutex::new(conn),
            allowed,
            own: (!vault.revocations()?.contains_key(&vault.author.device))
                .then_some(vault.author.device),
            activity_roster,
            activity_owners,
            path: vault.store.path().to_path_buf(),
        };
        self.vaults
            .write()
            .map_err(|_| Error::Format)?
            .insert(vault.id(), served);
        Ok(())
    }

    fn with<T>(&self, vault: VaultId, f: impl FnOnce(&Connection) -> Option<T>) -> Option<T> {
        let vaults = self.vaults.read().ok()?;
        let served = vaults.get(&vault)?;
        crate::travel::ensure_path_available(&served.path, || Ok(vault)).ok()?;
        let conn = served.conn.lock().ok()?;
        f(&conn)
    }
}

fn head_of(conn: &Connection, device: &[u8]) -> Option<Head> {
    let id = DeviceId::from_bytes(device.try_into().ok()?);
    let retained = crate::sync::checkpoint::log_base(conn, id)
        .ok()
        .flatten()
        .map(Head::from);
    let newest = conn
        .query_row(
            "SELECT seq, hash FROM log_frames WHERE device_id = ?1 ORDER BY seq DESC LIMIT 1",
            [device],
            |r| Ok((r.get::<_, i64>(0)?, r.get::<_, Vec<u8>>(1)?)),
        )
        .optional()
        .ok()
        .flatten()
        .and_then(|(seq, hash)| {
            Some(Head {
                seq: u64::try_from(seq).ok()?,
                hash: hash.try_into().ok()?,
            })
        });
    newest
        .into_iter()
        .chain(retained)
        .max_by_key(|head| head.seq)
}

impl LogSource for VaultSource {
    fn retained_checkpoint(&self, vault: VaultId) -> Option<Vec<u8>> {
        self.with(vault, |conn| {
            conn.query_row(
                "SELECT value FROM meta WHERE key=?1",
                [crate::sync::checkpoint::RETAINED],
                |row| row.get(0),
            )
            .optional()
            .ok()
            .flatten()
        })
    }
    fn allowed(&self, vault: VaultId, endpoint: &[u8; 32]) -> bool {
        self.vaults
            .read()
            .ok()
            .and_then(|v| {
                v.get(&vault).map(|s| {
                    s.allowed.contains(endpoint)
                        && crate::travel::ensure_path_available(&s.path, || Ok(vault)).is_ok()
                })
            })
            .unwrap_or(false)
    }

    fn activity(&self, vault: VaultId, device: DeviceId, requester: &[u8; 32]) -> Option<Vec<u8>> {
        use rs_pass_sync_proto::activity::ActivityPacket;
        let vaults = self.vaults.read().ok()?;
        let served = vaults.get(&vault)?;
        crate::travel::ensure_path_available(&served.path, || Ok(vault)).ok()?;
        if !served.allowed.contains(requester) {
            return None;
        }
        let conn = served.conn.lock().ok()?;
        let bytes = crate::activity::shared::packet(&conn, device).ok()??;
        let packet = ActivityPacket::decode(&bytes).ok()?;
        if !served.activity_owners.contains(requester)
            && packet.cert().device_key.to_bytes() != *requester
        {
            return None;
        }
        if packet.cert().device_id != device
            || (Some(device) != served.own
                && !served
                    .allowed
                    .contains(&packet.cert().device_key.to_bytes()))
        {
            return None;
        }
        let roster = served.activity_roster.as_ref()?;
        if packet.vault() != vault {
            return None;
        }
        ActivityPacket::actor(packet.cert(), roster).ok()?;
        if packet.cert().device_key.to_bytes() != *requester {
            packet.verify(vault, roster).ok()?;
        }
        Some(bytes)
    }

    fn join(&self, vault: VaultId) -> Option<Vec<u8>> {
        self.with(vault, |c| {
            c.query_row("SELECT value FROM meta WHERE key = ?1", [JOIN], |r| {
                r.get(0)
            })
            .optional()
            .ok()
            .flatten()
        })
    }

    fn heads(&self, vault: VaultId) -> Option<Heads> {
        self.with(vault, |c| {
            let mut stmt = c
                .prepare("SELECT DISTINCT device_id FROM log_frames")
                .ok()?;
            let ids: Vec<Vec<u8>> = stmt
                .query_map([], |r| r.get(0))
                .ok()?
                .filter_map(std::result::Result::ok)
                .collect();
            let devices = ids
                .iter()
                .filter_map(|id| {
                    let device_id = DeviceId::from_bytes(id.as_slice().try_into().ok()?);
                    Some(DeviceHead {
                        device_id,
                        head: head_of(c, id)?,
                    })
                })
                .collect();
            Some(Heads {
                devices,
                vault_seq: 0,
            })
        })
    }

    fn chunk(&self, vault: VaultId, device: DeviceId, after: u64, max: usize) -> Option<LogChunk> {
        self.with(vault, |c| {
            let id = device.as_bytes().as_slice();
            let head = head_of(c, id)?;
            let base = crate::sync::checkpoint::log_base(c, device)
                .ok()?
                .map(Head::from);
            let after = i64::try_from(base.map_or(after, |base| after.max(base.seq))).ok()?;
            let mut stmt = c
                .prepare(
                    "SELECT frame FROM log_frames WHERE device_id = ?1 AND seq > ?2 ORDER BY seq",
                )
                .ok()?;
            let mut frames = Vec::new();
            for frame in stmt
                .query_map(params![id, after], |r| r.get::<_, Vec<u8>>(0))
                .ok()?
            {
                let frame = frame.ok()?;
                if !frames.is_empty() && frames.len() + frame.len() > max {
                    break;
                }
                frames.extend_from_slice(&frame);
            }
            let first = if after > 0 {
                c.query_row(
                    "SELECT frame FROM log_frames WHERE device_id = ?1 AND seq = 1",
                    [id],
                    |r| r.get(0),
                )
                .ok()?
            } else {
                Vec::new()
            };
            Some(LogChunk {
                head,
                first,
                frames,
                base,
            })
        })
    }
}
