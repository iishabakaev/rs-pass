//! A bounded log stays historical. Resuming writes starts a distinct certified
//! chain, so a previous author's local drafts never enter its outgoing queue.

use rs_pass_crypto::SigningKey;
use rs_pass_model::DeviceId;
use rs_pass_sync_proto::membership::{Bound, Role, Roster};
use rs_pass_sync_proto::{Authority as _, DeviceCert, DeviceLabel};
use rusqlite::params;

use crate::header::Header;
use crate::store::{DeviceRow, add_device, set_meta};
use crate::sync::{OWN_CURSOR, PUSHED, cursor_key};
use crate::{Error, Result, Vault};

// A viewer may have local merge records even if the owner never saw its certificate.
const PRIVATE_AUTHOR: &str = "sync.viewer_author";

impl Vault {
    pub(crate) fn check_session_header(&self) -> Result<()> {
        if self.store.meta::<[u8; 16]>("device_id")? != Some(*self.author.device.as_bytes())
            || self.store.meta::<u32>("key_epoch")? != Some(self.header.epoch())
        {
            return Err(Error::KeyEpochConflict);
        }
        Ok(())
    }

    pub(super) fn private_author(&self) -> Result<bool> {
        Ok(self.store.meta::<[u8; 16]>(PRIVATE_AUTHOR)? == Some(*self.author.device.as_bytes()))
    }

    pub(super) fn follow_role(&mut self, roster: &Roster, role: Role) -> Result<()> {
        if !role.writes() {
            if !self.private_author()?
                && self.store.count_authored_after(
                    self.author.device,
                    self.store.meta(PUSHED)?.unwrap_or(0),
                )? > 0
            {
                set_meta(
                    self.store.conn(),
                    PRIVATE_AUTHOR,
                    self.author.device.as_bytes(),
                )?;
            }
            return Ok(());
        }
        let cert = self.own_cert()?;
        // A service cache is ephemeral and its identity belongs to the issued token.
        if cert.platform.as_deref() == Some("service")
            || (roster.frame_bound(&cert).is_none() && !self.private_author()?)
        {
            return Ok(());
        }
        let next = self.batch(|vault| {
            vault.writer_roster()?.ok_or(Error::NotMember)?;
            vault.stage_author()
        })?;
        self.install_author(next);
        Ok(())
    }

    pub(super) fn writer_roster(&self) -> Result<Option<Roster>> {
        let Some(roster) = self.roster()? else {
            return Ok(None);
        };
        let member = roster
            .active(&self.header.user_id())
            .ok_or(Error::NotMember)?;
        if member.key.public != self.user {
            return Err(Error::Rekeyed);
        }
        if !member.role.writes() {
            return Err(Error::ReadOnly);
        }
        // A verified join may already have removed a recipient while persisting
        // the newer keys failed. Never produce another edit with the old epoch.
        if roster.epoch_conflict
            || roster
                .keys
                .as_ref()
                .is_some_and(|k| k.epoch > self.header.epoch())
        {
            return Err(Error::KeyEpochConflict);
        }
        Ok(Some(roster))
    }

    /// Called inside the same transaction as the leave, or on first observing
    /// the promotion. Keep the old certificate for verifying local history.
    pub(super) fn stage_author(&self) -> Result<(Header, SigningKey)> {
        self.check_session_header()?;
        if self.pending_rekey()? {
            return Err(Error::KeyEpochConflict);
        }
        if self.revocations()?.contains_key(&self.author.device) {
            return Err(Error::Revoked);
        }
        let previous = self.own_cert()?;
        let id = DeviceId::new_random();
        let key = SigningKey::generate()?;
        let cert = DeviceCert::issue_as(
            self.keys.user.signing_key(),
            Some(self.header.user_id()),
            id,
            &key.verifying_key(),
            crate::session::now(),
            DeviceLabel {
                name: previous.name,
                platform: previous.platform,
            },
        )?;
        let db = self.store.conn();
        let published: i64 = self.store.meta(PUSHED)?.unwrap_or(0);
        db.execute(
            "INSERT OR IGNORE INTO meta(key,value)
             SELECT ?1 || hex(signature), 1 FROM records WHERE device_id = ?2 AND seq > ?3",
            params![
                super::DRAFT_PREFIX,
                self.author.device.as_bytes(),
                published
            ],
        )?;
        add_device(
            db,
            &DeviceRow {
                id,
                verifying_key: key.verifying_key().to_bytes(),
                cert: cert.to_cbor()?,
            },
        )?;
        set_meta(db, "device_id", id.as_bytes())?;
        set_meta(db, "device_key", &key.wrap(&self.kek, id.as_bytes())?)?;
        if let Some(cursor) = self.store.meta::<Vec<u8>>(OWN_CURSOR)? {
            set_meta(db, &cursor_key(self.author.device), &cursor)?;
        }
        db.execute(
            "DELETE FROM meta WHERE key IN (?1, ?2, ?3)",
            [OWN_CURSOR, PUSHED, PRIVATE_AUTHOR],
        )?;
        Ok((Header::read(&self.store)?, key))
    }

    /// After Remove, only a new certificate, still-valid control frames and
    /// Remove itself can be sent. The old writer's drafts never extend this bound.
    pub(super) fn leave_bound(&self, after: &Roster, device_id: DeviceId) -> Result<Bound> {
        let start = self.cursor(crate::sync::OWN_CURSOR)?.map_or(0, |c| c.seq);
        let revocations = self
            .revocations()?
            .values()
            .filter(|(r, pushed)| !pushed && after.verify_revocation(r).is_ok())
            .count();
        let entries = crate::store::count_unpushed_entries(self.store.conn())?;
        let count = usize::from(start == 0) + revocations + entries + 1;
        let pending = u64::try_from(count).map_err(|_| Error::Format)?;
        Ok(Bound {
            device_id,
            accepted_until: start.checked_add(pending).ok_or(Error::Format)?,
        })
    }

    pub(super) fn install_author(&mut self, (header, key): (Header, SigningKey)) {
        self.devices.insert(header.device_id, key.verifying_key());
        self.author.device = header.device_id;
        self.header = header;
        self.keys.device = key;
    }
}
