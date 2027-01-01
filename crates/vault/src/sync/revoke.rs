//! Device revocation (`docs/tech/sync.md` § Revocation): user-signed, carried in the join file
//! and the revoker's log; later frames of the revoked device are not accepted.

use std::collections::HashMap;

use rs_pass_model::DeviceId;
use rs_pass_sync_client::Transport;
use rs_pass_sync_proto::{DeviceRevocation, JoinInfo};

use super::cursor_key;
use crate::session::now;
use crate::store::{put_revocation, set_meta};
use crate::{Error, Result, Vault};

impl Vault {
    /// Revoke another device: its log frames after what this device has merged are refused by
    /// every device that syncs afterwards, and the vault keys rotate. Reads the join file first
    /// (an attached folder or server must answer, else nothing changes), then publishes the
    /// revocation there; if that last step fails it goes out with the next [`Vault::sync_now`].
    /// The revoked device keeps its local copy (and the vault keys it already holds).
    ///
    /// # Errors
    /// [`Error::CannotRevoke`] for this device or an unknown one, [`Error::NotOwner`] for
    /// a shared rotation without owner rights, errors reading the join file or storage.
    pub fn revoke_device(&mut self, device: DeviceId) -> Result<()> {
        let targets = self.sync_targets()?;
        let joins = targets
            .iter()
            .map(super::SyncTarget::fetch_join)
            .collect::<Result<Vec<_>>>()?;
        self.revoke_after_joins(device, &joins)?;
        // Already stored locally. Unreachable destinations catch up on the next round.
        for target in targets {
            if let Ok(transport) = target.open(self) {
                let _ = self.sync_join(transport.as_ref());
            }
        }
        Ok(())
    }

    /// The local part of [`Vault::revoke_device`], for callers that fetch the join file without
    /// the vault ([`crate::SyncTarget::fetch_join`]): takes in its revocations and key epoch,
    /// then stores the revocation and rotates the keys. The next sync round publishes both.
    ///
    /// # Errors
    /// [`Error::CannotRevoke`] for this device or an unknown one, [`Error::NotOwner`] for
    /// a shared rotation without owner rights, key epoch conflicts or storage errors.
    pub fn revoke_after_join(&mut self, device: DeviceId, join: Option<&JoinInfo>) -> Result<()> {
        self.revoke_from_sources(device, join.into_iter())
    }

    /// Apply joins fetched from every configured folder and server before rotating keys.
    ///
    /// # Errors
    /// As [`Self::revoke_after_join`].
    pub fn revoke_after_joins(
        &mut self,
        device: DeviceId,
        joins: &[Option<JoinInfo>],
    ) -> Result<()> {
        self.revoke_from_sources(device, joins.iter().filter_map(Option::as_ref))
    }

    fn revoke_from_sources<'a>(
        &mut self,
        device: DeviceId,
        joins: impl Iterator<Item = &'a JoinInfo>,
    ) -> Result<()> {
        if device == self.author.device || !self.devices.contains_key(&device) {
            return Err(Error::CannotRevoke(device));
        }
        for join in joins {
            self.absorb_join(join)?;
        }
        self.rotate_after(|vault| vault.stage_revocation(device))
    }

    pub(crate) fn stage_revocation(&mut self, device: DeviceId) -> Result<()> {
        let accepted_until = self.cursor(&cursor_key(device))?.map_or(0, |c| c.seq);
        let revocation =
            DeviceRevocation::issue(self.keys.user.signing_key(), device, accepted_until, now())?;
        self.adopt_revocation(&revocation, false).map(drop)
    }

    /// Store a verified revocation. Revocation of this device: [`Error::Revoked`].
    pub(crate) fn adopt_revocation(&mut self, r: &DeviceRevocation, pushed: bool) -> Result<bool> {
        self.with_authority(|a| a.verify_revocation(r))??;
        if r.device_id == self.author.device {
            return Err(Error::Revoked);
        }
        put_revocation(
            self.store.conn(),
            r.device_id,
            r.accepted_until,
            &r.to_cbor()?,
            pushed,
        )
    }

    /// Absorb membership entries, revocations and a newer key epoch from the join file, then
    /// publish ours there if any is missing (`docs/tech/sharing.md` § Where entries live).
    pub(super) fn sync_join(&mut self, transport: &dyn Transport) -> Result<()> {
        let Some(join) = transport.read_join()? else {
            return Ok(());
        };
        if let Some(info) = self.absorb_join(&join)? {
            transport.replace_join(&info)?;
        }
        Ok(())
    }

    /// Take in a fetched join file (membership entries, revocations, key epoch); returns the
    /// join file to publish if it misses something of ours.
    pub(crate) fn absorb_join(&mut self, join: &JoinInfo) -> Result<Option<JoinInfo>> {
        if self.join_is_stale(join)? {
            return self.republish(join);
        }
        self.absorb_join_entries(join)?;
        let roster = self.roster()?;
        self.verify_join(join, roster.as_ref())?;
        for r in &join.revocations {
            self.adopt_revocation(r, true)?;
        }
        if roster.is_some() {
            // A member that just left still pushes its leave; refused after the pull.
            match self.adopt_roster() {
                Err(Error::NotMember) => {}
                other => other?,
            }
        } else {
            if self.header.conflicts_with(join) {
                return Err(Error::KeyEpochConflict);
            }
            if join.epoch > self.header.epoch() {
                self.commit_epoch(|_, header, keys| {
                    header.adopt_join(join, keys)?;
                    Ok(None)
                })?;
            }
        }
        if self.join_misses_ours(join)? {
            return self.republish(join);
        }
        Ok(None)
    }

    /// With a local log: the file's entries are not signed by a current key (`JoinTrust`).
    fn join_is_stale(&self, join: &JoinInfo) -> Result<bool> {
        let Some(local) = self.roster()? else {
            return Ok(false);
        };
        let mut set = self.membership()?;
        for e in &join.entries {
            set.insert(e.clone())?;
        }
        let anchor = local.anchor.ok_or(Error::Format)?;
        let tentative = set.fold(self.id(), &anchor);
        Ok(super::shared::trust_join(join, &tentative)? == super::shared::JoinTrust::Stale)
    }

    fn absorb_join_entries(&mut self, join: &JoinInfo) -> Result<()> {
        if join.entries.is_empty() || self.roster()?.is_some() {
            self.absorb_entries(&join.entries)?;
            return Ok(());
        }
        // Another device of this account started the log (share, rekey): its genesis must
        // be this account's key. Checked before storing any entry of the file.
        let (_, anchor) =
            super::shared::join_roster(join, self.id())?.ok_or(Error::FolderMismatch)?;
        if anchor != self.user.signing().to_bytes() {
            return Err(Error::FolderMismatch);
        }
        self.absorb_entries(&join.entries)?;
        set_meta(
            self.store.conn(),
            crate::members::ANCHOR,
            &anchor.as_slice(),
        )
    }

    /// The file lacks a revocation, membership entry or key epoch this vault has.
    fn join_misses_ours(&self, join: &JoinInfo) -> Result<bool> {
        let local = self.revocations()?;
        let published: HashMap<DeviceId, u64> = join
            .revocations
            .iter()
            .map(|r| (r.device_id, r.accepted_until))
            .collect();
        let missing = local.values().any(|(r, _)| {
            published
                .get(&r.device_id)
                .is_none_or(|u| *u < r.accepted_until)
        });
        let entries_missing = self.membership()?.len() > join.entries.len();
        let checkpoint_missing = self.checkpoint_reference(join.checkpoint)? != join.checkpoint;
        Ok(missing || entries_missing || self.header.epoch() > join.epoch || checkpoint_missing)
    }

    fn republish(&self, join: &JoinInfo) -> Result<Option<JoinInfo>> {
        let mut list: Vec<DeviceRevocation> =
            self.revocations()?.into_values().map(|(r, _)| r).collect();
        list.sort_by_key(|r| *r.device_id.as_bytes());
        self.build_join(join, list)
    }
}
