//! Transfer the right to consume every HOTP source on one item.

use std::collections::BTreeSet;

use rs_pass_crypto::SigningKey;
use rs_pass_model::{CustomKind, DeviceId, Hlc, Item, ItemId, ItemKind, SecretText};
use rs_pass_sync_proto::hotp::{CounterSource, HotpState};
use rs_pass_sync_proto::{DeviceCert, ItemState};

use crate::record::{Author, SignedRecord};
use crate::{DeviceInfo, Error, Result, Vault};

use super::custom_source;

impl Vault {
    /// The device this copy currently knows is authorized to generate HOTP for the item.
    ///
    /// # Errors
    /// Missing, trashed or non-HOTP item, unverified authority, or a storage error.
    pub fn hotp_authority(&self, id: ItemId) -> Result<DeviceId> {
        let state = self.state(id)?.ok_or(Error::NotFound(id))?;
        if state.item.deleted_at.is_some() {
            return Err(Error::NotFound(id));
        }
        if !possible_uris(&state.item).any(|(_, uri)| rs_pass_otp::is_hotp(uri).unwrap_or(false)) {
            return Err(Error::NoHotp);
        }
        self.verified_hotp_authority(&state)
    }

    /// Give another certified, writable device the sole right to generate for this item.
    /// This device stops at commit. The recipient can start only after applying the
    /// signed revision through any sync transport. No code or counter is consumed.
    ///
    /// # Errors
    /// The item is missing or has no HOTP, this device lacks verified writable authority,
    /// the recipient is ineligible, or the write fails. Cannot run inside a batch.
    pub fn transfer_hotp(&mut self, id: ItemId, destination: DeviceId) -> Result<()> {
        tracing::debug!("HOTP authority transfer started");
        let result = self.edit_active_state(id, |vault, state| {
            vault.check_hotp_authority(state)?;
            if !vault.hotp_destinations()?.contains(&destination) {
                return Err(Error::HotpDestination);
            }
            let mut hotp = state.hotp().cloned().unwrap_or_default();
            if !remember_uri_counters(&state.item, &mut hotp) {
                return Err(Error::NoHotp);
            }
            hotp.transfer(vault.id(), id, destination, &vault.keys.device);
            state.set_hotp(Some(hotp));
            Ok(())
        });
        match &result {
            Ok(()) => tracing::debug!("HOTP authority transfer completed"),
            Err(error) => tracing::warn!(
                cause = crate::members::operation_log::cause(error),
                "HOTP authority transfer failed"
            ),
        }
        result
    }

    /// Preserve authority held by this retiring identity. The new device signs each
    /// containing record, with the old device's surrender inside. The records belong
    /// to the same transaction as replacement of the device key.
    pub(crate) fn stage_hotp_rekey(&self, device: DeviceId, key: &SigningKey) -> Result<Hlc> {
        debug_assert!(!self.store.conn().is_autocommit());
        let mut clock = self.clock.max(self.store.max_hlc()?);
        let roster = self.roster()?;
        if self.hotp_backup()?
            || self.revocations()?.contains_key(&self.author.device)
            || roster.as_ref().is_some_and(|roster| {
                !roster
                    .active(&self.header.user_id())
                    .is_some_and(|member| member.role.writes())
            })
        {
            return Ok(clock);
        }
        let author = Author {
            vault: self.id(),
            device,
        };
        let wall = u64::try_from(crate::session::now().0).unwrap_or_default();
        for record in self.store.latest(self.id())? {
            if record.record.deleted {
                continue;
            }
            self.verify(&record)?;
            let index = record.open_index(&self.keys)?;
            let mut state = match record.open_state(&self.keys, &index) {
                Err(Error::NewerFormat) => continue,
                result => result?,
            };
            if self.verified_hotp_authority(&state).ok() != Some(self.author.device) {
                continue;
            }
            let mut hotp = state.hotp().cloned().unwrap_or_default();
            if !remember_uri_counters(&state.item, &mut hotp) && state.hotp().is_none() {
                continue;
            }
            hotp.transfer(self.id(), state.item.id, device, &self.keys.device);
            state.set_hotp(Some(hotp));
            clock = clock.tick(wall);
            self.store.insert(&SignedRecord::seal_as(
                &self.keys, author, clock, &state, key,
            )?)?;
        }
        Ok(clock)
    }

    /// Passive preflight for an unlocked picker. Consumption repeats the check
    /// with the current item and counter under the writer lock.
    ///
    /// # Errors
    /// Integrity or storage errors while checking the item or its authorization.
    pub fn can_generate_hotp(
        &self,
        id: ItemId,
        field: Option<super::SelectedHotpField<'_>>,
    ) -> Result<bool> {
        let Some(mut state) = self.state(id)? else {
            return Ok(false);
        };
        if state.item.deleted_at.is_some() || !self.local_hotp_authority(&state)? {
            return Ok(false);
        }
        let Ok(uri) = super::chosen_hotp_uri(&mut state.item, field) else {
            return Ok(false);
        };
        let Ok(Some((seed, counter))) = rs_pass_otp::hotp_position(uri.value) else {
            return Ok(false);
        };
        let source = uri.source;
        Ok(counter < u64::MAX
            && state
                .hotp()
                .is_none_or(|h| h.floor(source, &seed) < u64::MAX))
    }

    fn local_hotp_authority(&self, state: &ItemState) -> Result<bool> {
        match self
            .check_writable()
            .and_then(|()| self.check_hotp_authority(state))
        {
            Ok(()) => Ok(true),
            Err(
                Error::ReadOnly
                | Error::NotMember
                | Error::HotpBackup
                | Error::Revoked
                | Error::HotpOtherDevice(_),
            ) => Ok(false),
            Err(error) => Err(error),
        }
    }

    /// Active writable devices that can receive this item's authority. Returns `None`
    /// when this copy cannot generate for the item.
    ///
    /// # Errors
    /// Storage, item, membership or authority verification errors.
    pub fn hotp_transfer_targets(&self, id: ItemId) -> Result<Option<Vec<DeviceInfo>>> {
        let state = self.state(id)?.ok_or(Error::NotFound(id))?;
        if state.item.deleted_at.is_some() {
            return Err(Error::NotFound(id));
        }
        if !self.local_hotp_authority(&state)? {
            return Ok(None);
        }
        let eligible = self.hotp_destinations()?;
        Ok(Some(
            self.devices()?
                .into_iter()
                .filter(|device| eligible.contains(&device.id))
                .collect(),
        ))
    }

    fn verified_hotp_authority(&self, state: &ItemState) -> Result<DeviceId> {
        let origin = state.hotp_origin();
        if !self.devices.contains_key(&origin) {
            return Err(Error::HotpAuthority);
        }
        match state.hotp() {
            None => Ok(origin),
            Some(hotp) => hotp
                .authority(self.id(), state.item.id, origin, |device| {
                    self.devices.get(&device).copied()
                })
                .ok_or(Error::HotpAuthority),
        }
    }

    fn hotp_backup(&self) -> Result<bool> {
        Ok(self
            .store
            .meta::<bool>(crate::backup::HOTP_BACKUP)?
            .unwrap_or(false)
            || self.sync_recovering()?)
    }

    pub(super) fn check_hotp_authority(&self, state: &ItemState) -> Result<()> {
        if self.hotp_backup()? {
            return Err(Error::HotpBackup);
        }
        if self.revocations()?.contains_key(&self.author.device) {
            return Err(Error::Revoked);
        }
        let authorized = self.verified_hotp_authority(state)?;
        if self.author.device != authorized {
            return Err(Error::HotpOtherDevice(authorized));
        }
        Ok(())
    }

    fn hotp_destinations(&self) -> Result<BTreeSet<DeviceId>> {
        let revoked = self.revocations()?;
        let roster = self.roster()?;
        let mut eligible = BTreeSet::new();
        for row in self.store.devices()? {
            if row.id == self.author.device || revoked.contains_key(&row.id) {
                continue;
            }
            let cert = DeviceCert::from_cbor(&row.cert)?;
            if cert.device_id == row.id
                && self.devices.get(&row.id) == Some(&cert.device_key)
                && match &roster {
                    Some(roster) => roster.may_write(&cert),
                    None => cert.verify(self.user.signing()).is_ok(),
                }
            {
                eligible.insert(row.id);
            }
        }
        Ok(eligible)
    }
}

fn remember_uri_counters(item: &Item, hotp: &mut HotpState) -> bool {
    let mut found = false;
    for (source, uri) in possible_uris(item) {
        if let Ok(Some((seed, next))) = rs_pass_otp::hotp_position(uri) {
            hotp.advance(source, &seed, next);
            found = true;
        }
    }
    found
}

fn possible_uris(item: &Item) -> impl Iterator<Item = (CounterSource, &SecretText)> {
    let builtin = match &item.kind {
        ItemKind::Totp(otp) => Some(&otp.uri),
        ItemKind::Login(login) => login.totp.as_ref(),
        _ => None,
    };
    let custom = item
        .custom
        .iter()
        .filter(|field| field.kind == CustomKind::Totp)
        .map(|field| (custom_source(field), &field.value));
    builtin
        .into_iter()
        .map(|uri| (CounterSource::Builtin, uri))
        .chain(custom)
}
