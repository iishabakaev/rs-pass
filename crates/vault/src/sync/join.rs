//! Joining a vault from a folder or a server as a new device (`docs/tech/sync.md`
//! § Folder transport, § Server transport).

use std::path::Path;

use rs_pass_crypto::SecretKey;
use rs_pass_model::VaultId;
use rs_pass_sync_client::{FolderTransport, ServerTransport, Transport};
use rs_pass_sync_proto::JoinInfo;
use secrecy::SecretString;

use super::{FOLDER, JOIN, SERVER, locate, shared, utf8};
use crate::header::{Header, Unlocked};
use crate::store::{DeviceRow, Store, add_device, set_meta};
use crate::{Error, Result, SyncReport, Vault};

impl Vault {
    /// Join file of this vault as this device would publish it.
    pub(crate) fn current_join(&self) -> Result<JoinInfo> {
        let base = match self.store.meta::<Vec<u8>>(JOIN)? {
            Some(b) => JoinInfo::from_cbor(&b)?,
            None => self.header.join_info(&self.keys.user)?,
        };
        let mut revocations: Vec<_> = self.revocations()?.into_values().map(|(r, _)| r).collect();
        revocations.sort_by_key(|r| *r.device_id.as_bytes());
        let mut join = self.build_join(&base, revocations)?.unwrap_or(base);
        self.merge_acks(&mut join)?;
        Ok(join)
    }

    pub(super) fn publish_join(&self, transport: &dyn Transport) -> Result<()> {
        // A member's header belongs to the member. The authenticated membership
        // anchor survives detach even when the previous join and its checkpoint do not.
        let roster = self.roster()?;
        if let Some(local) = &roster
            && local.genesis_user != self.header.user_id()
            && self.store.meta::<Vec<u8>>(JOIN)?.is_none()
        {
            let existing = transport.read_join()?.ok_or(Error::FolderMismatch)?;
            self.verify_join(&existing, Some(local))?;
            let (_, anchor) =
                shared::join_roster(&existing, self.id())?.ok_or(Error::FolderMismatch)?;
            if existing.user_id != local.genesis_user
                || local
                    .anchor
                    .as_ref()
                    .is_none_or(|key| key.to_bytes() != anchor)
            {
                return Err(Error::FolderMismatch);
            }
            return Ok(());
        }
        let info = self.current_join()?;
        match transport.read_join()? {
            // Ours, maybe with newer revocations or key epoch (another device attached
            // first): `sync_join` absorbs those.
            Some(existing)
                if self.verify_join(&existing, roster.as_ref()).is_ok()
                    && existing.user_id == info.user_id
                    && existing.user_public == info.user_public =>
            {
                Ok(())
            }
            Some(_) => Err(Error::FolderMismatch),
            None => Ok(transport.write_join(&info)?),
        }
    }

    /// New local vault at `local_path` for an existing vault in `folder`, unlocked with its
    /// password and Secret Key; this device gets its own key and certificate, then syncs.
    ///
    /// # Errors
    /// [`Error::Exists`] if `local_path` exists; [`Error::FolderVaults`] if `folder` holds no
    /// or several vaults; [`Error::Unlock`] on wrong password or Secret Key; sync errors.
    pub fn join(
        folder: &Path,
        local_path: &Path,
        password: &SecretString,
        secret_key: &SecretKey,
    ) -> Result<Self> {
        Self::join_with_report(folder, local_path, password, secret_key).map(|(vault, _)| vault)
    }

    /// Like [`Self::join`], also returning the first exchange's per-log results.
    ///
    /// # Errors
    /// As for [`Self::join`].
    pub fn join_with_report(
        folder: &Path,
        local_path: &Path,
        password: &SecretString,
        secret_key: &SecretKey,
    ) -> Result<(Self, SyncReport)> {
        if local_path.try_exists().unwrap_or(true) {
            return Err(Error::Exists(local_path.to_path_buf()));
        }
        let (root, vault_id) = locate(folder)?;
        let transport = FolderTransport::open(&root, vault_id)?;
        let at = (FOLDER, utf8(&root)?);
        Self::join_from(&transport, vault_id, at, local_path, password, secret_key)
    }

    /// [`Vault::join`] for a vault on a sync server; `vault_id` as shown by
    /// `rs-pass sync status` on an attached device.
    ///
    /// # Errors
    /// As [`Vault::join`]; [`Error::FolderVaults`] if the server does not hold `vault_id`;
    /// network errors.
    pub fn join_server(
        server: &str,
        vault_id: VaultId,
        local_path: &Path,
        password: &SecretString,
        secret_key: &SecretKey,
    ) -> Result<Self> {
        Self::join_server_with_report(server, vault_id, local_path, password, secret_key)
            .map(|(vault, _)| vault)
    }

    /// Like [`Self::join_server`], also returning the first exchange's per-log results.
    ///
    /// # Errors
    /// As for [`Self::join_server`].
    pub fn join_server_with_report(
        server: &str,
        vault_id: VaultId,
        local_path: &Path,
        password: &SecretString,
        secret_key: &SecretKey,
    ) -> Result<(Self, SyncReport)> {
        if local_path.try_exists().unwrap_or(true) {
            return Err(Error::Exists(local_path.to_path_buf()));
        }
        let transport = ServerTransport::open(server, vault_id)?;
        Self::join_from(
            &transport,
            vault_id,
            (SERVER, server),
            local_path,
            password,
            secret_key,
        )
    }

    fn join_from(
        transport: &dyn Transport,
        vault_id: VaultId,
        (key, location): (&str, &str),
        local_path: &Path,
        password: &SecretString,
        secret_key: &SecretKey,
    ) -> Result<(Self, SyncReport)> {
        let join = transport.read_join()?.ok_or(Error::FolderVaults(0))?;
        let joined = Header::join(&join, vault_id, password, secret_key)?;
        Self::install_join(local_path, &join, vault_id, (key, location), joined)
    }

    pub(super) fn install_join(
        local_path: &Path,
        join: &JoinInfo,
        vault_id: VaultId,
        (key, location): (&str, &str),
        (header, unlocked, device): (Header, Unlocked, DeviceRow),
    ) -> Result<(Self, SyncReport)> {
        Store::create_exclusive(local_path, |mut store| {
            let tx = store.transaction()?;
            header.write(&tx)?;
            add_device(&tx, &device)?;
            if key == FOLDER {
                set_meta(&tx, FOLDER, &location)?;
            }
            shared::store_membership(&tx, join, vault_id)?;
            tx.commit()?;
            let mut vault = Self::open_session(store, header, unlocked)?;
            if key == SERVER {
                vault.save_server(location)?;
            }
            vault.bootstrap_from_join(join)?;
            let report = vault.sync_now()?;
            Ok((vault, report))
        })
    }
}
