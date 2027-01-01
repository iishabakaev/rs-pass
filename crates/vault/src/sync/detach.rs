//! Leave the attached folder or server so another one can be attached
//! (`docs/tech/sync.md` § Switching transports).

use rs_pass_sync_proto::DeviceRevocation;

use super::{FOLDER, OWN_CURSOR, PUSHED, SERVER};
use crate::session::now;
use crate::store::put_revocation;
use crate::{Error, Result, Vault};

/// A configured synchronization method on one vault.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SyncMethod {
    Folder,
    Server,
    Direct,
}

impl SyncMethod {
    pub(crate) const fn key(self) -> &'static str {
        match self {
            Self::Folder => FOLDER,
            Self::Server => SERVER,
            Self::Direct => super::P2P,
        }
    }

    pub(crate) const fn bit(self) -> u8 {
        match self {
            Self::Folder => 1,
            Self::Server => 2,
            Self::Direct => 4,
        }
    }

    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Folder => "folder",
            Self::Server => "server",
            Self::Direct => "p2p",
        }
    }
}

impl std::str::FromStr for SyncMethod {
    type Err = &'static str;
    fn from_str(value: &str) -> std::result::Result<Self, Self::Err> {
        match value {
            "folder" => Ok(Self::Folder),
            "server" => Ok(Self::Server),
            "p2p" => Ok(Self::Direct),
            _ => Err("expected folder, server or p2p"),
        }
    }
}

impl Vault {
    /// Delete this vault and all its data from the attached server (owners), then detach.
    /// Other members' devices can no longer sync it there; every local copy stays.
    ///
    /// # Errors
    /// [`Error::NotAttached`] without a server; [`Error::NotOwner`]; the server refuses
    /// non-owners too; network errors (nothing changed locally then).
    pub fn delete_from_server(&mut self) -> Result<()> {
        let server = self.sync_server()?.ok_or(Error::NotAttached)?;
        if self.my_role()? != Some(rs_pass_sync_proto::membership::Role::Owner) {
            return Err(Error::NotOwner);
        }
        self.server_session(&server)?.delete_vault()?;
        self.sync_detach_method(SyncMethod::Server)
    }

    /// Disconnect one method on this device. Keep published history, identities and
    /// pending edits while any other method remains configured.
    ///
    /// # Errors
    /// [`Error::NotAttached`] for an inactive method; storage or crypto errors.
    pub fn sync_detach_method(&mut self, method: SyncMethod) -> Result<()> {
        let (count, selected): (i64, bool) = self.store.conn().query_row(
            "SELECT count(*), EXISTS(SELECT 1 FROM meta WHERE key = ?1)
             FROM meta WHERE key IN (?2, ?3, ?4)",
            [method.key(), FOLDER, SERVER, super::P2P],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )?;
        if !selected {
            return Err(Error::NotAttached);
        }
        if count == 1 {
            return self.sync_detach();
        }
        self.batch(|v| {
            if method == SyncMethod::Server {
                v.local_remove(SERVER)?;
            }
            let db = v.store.conn();
            db.execute(
                "DELETE FROM meta WHERE key=?1 OR key LIKE ?2",
                rusqlite::params![method.key(), format!("sync.mirror.{}.%", method.name())],
            )?;
            if method == SyncMethod::Direct {
                db.execute(
                    "DELETE FROM meta WHERE key IN ('p2p.peers','sync.direct_contact')",
                    [],
                )?;
            }
            v.checked_recovery_source(method.bit())?;
            super::history::bump_config(db)
        })
    }

    /// Stop syncing through the attached folder or server; nothing there is deleted.
    /// Device logs restart on the next transport, so: cursors are cleared, every item is
    /// re-sealed as this device's record (the new transport then holds the full current
    /// state even if other devices never move), and revocations are re-issued to refuse
    /// every frame of the revoked devices there.
    ///
    /// # Errors
    /// Storage and crypto errors.
    pub fn sync_detach(&mut self) -> Result<()> {
        let revoked: Vec<_> = self.revocations()?.into_keys().collect();
        let mut reissued = Vec::with_capacity(revoked.len());
        for device in revoked {
            let r = DeviceRevocation::issue(self.keys.user.signing_key(), device, 0, now())?;
            reissued.push(r);
        }
        self.batch(|v| {
            if v.store.meta::<String>(SERVER)?.is_some() {
                v.local_remove(SERVER)?;
            }
            let db = v.store.conn();
            db.execute(
                "DELETE FROM meta WHERE key IN (?1,?2,?3,?4,?5,?6,?7,?8,?9,'p2p.peers','sync.direct_contact')
                 OR key LIKE 'sync.cursor.%' OR key LIKE 'sync.mirror.%' OR key LIKE 'sync.leave.%'
                 OR key LIKE 'sync.checkpoint.%'",
                [FOLDER,SERVER,OWN_CURSOR,PUSHED,super::P2P,super::JOIN,super::RESTORED,
                 super::history::RECOVERY,super::history::MIRROR])?;
            db.execute("DELETE FROM log_frames", [])?;
            db.execute("DELETE FROM revocations", [])?;
            for r in &reissued {
                put_revocation(db, r.device_id, 0, &r.to_cbor()?, false)?;
            }
            super::history::bump_config(db)?;
            v.reseal_all()
        })
    }

    /// Current state of every item as a new record by this device (fresh item keys,
    /// current key epoch).
    fn reseal_all(&mut self) -> Result<()> {
        if !self.my_role()?.is_some_and(crate::Role::writes) {
            return Ok(());
        }
        // The UI index excludes purges and may predate another writer's commit.
        let (_, latest) = self.snapshot()?;
        for signed in latest {
            if signed.record.deleted {
                self.delete_history(signed.record.id)?;
            } else {
                let state = signed.open_state(&self.keys, &signed.open_index(&self.keys)?)?;
                let hlc = self.tick();
                self.store_state(hlc, &state)?;
            }
        }
        Ok(())
    }
}
