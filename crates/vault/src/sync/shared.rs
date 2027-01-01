//! Join files of shared vaults and joining one as a member (`docs/tech/sharing.md`
//! § Where entries live, § Joining a shared vault).

use std::path::{Path, PathBuf};

use rs_pass_crypto::{Kek, SecretKey};
use rs_pass_model::VaultId;
use rs_pass_sync_client::{FolderTransport, ServerTransport, Transport};
use rs_pass_sync_proto::membership::{Membership, Role, Roster};
use rs_pass_sync_proto::{DeviceRevocation, JoinInfo};
use secrecy::SecretString;

use super::{FOLDER, SERVER, locate, utf8};
use crate::header::Header;
use crate::members::ANCHOR;
use crate::store::{put_entry, set_meta};
use crate::{Error, Result, SyncReport, Vault};

/// How far a verified join file is trusted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum JoinTrust {
    /// Signed by the creator's or the named owner's current key.
    Current,
    /// Signed by a key replaced in a rekey: not yet republished. Its contents are ignored
    /// (whoever kept the old key could have written it); only republishing is due.
    Stale,
}

/// Signed by the creator's current key, or by the owner it names.
pub(super) fn check_join(join: &JoinInfo, roster: &Roster) -> Result<()> {
    match trust_join(join, roster)? {
        JoinTrust::Current => Ok(()),
        JoinTrust::Stale => Err(Error::FolderMismatch),
    }
}

/// [`check_join`], telling a join file signed before a rekey apart.
pub(crate) fn trust_join(join: &JoinInfo, roster: &Roster) -> Result<JoinTrust> {
    let member = match join.signer {
        None => {
            let creator = roster.active(&join.user_id).ok_or(Error::FolderMismatch)?;
            let known = creator.key.public == join.user_public
                || creator.old_keys.contains(join.user_public.signing());
            if !known {
                return Err(Error::FolderMismatch);
            }
            creator
        }
        Some(signer) => roster
            .active(&signer)
            .filter(|m| m.role == Role::Owner)
            .ok_or(Error::FolderMismatch)?,
    };
    if (member.key.public == join.user_public || join.signer.is_some())
        && join.verify_signed_by(member.key.public.signing()).is_ok()
    {
        return Ok(JoinTrust::Current);
    }
    if member
        .old_keys
        .iter()
        .any(|k| join.verify_signed_by(k).is_ok())
    {
        return Ok(JoinTrust::Stale);
    }
    Err(Error::FolderMismatch)
}

/// Membership and anchor of a vault first seen through `join`, if it has a log.
pub(crate) fn join_roster(
    join: &JoinInfo,
    vault_id: VaultId,
) -> Result<Option<(Roster, [u8; 32])>> {
    if join.entries.is_empty() {
        return Ok(None);
    }
    if join.entries.len() > rs_pass_sync_proto::membership::MAX_ENTRIES {
        return Err(Error::FolderMismatch);
    }
    let set = Membership::from_entries(join.entries.iter().cloned())?;
    let anchor = set
        .anchor_for(vault_id, &join.user_id, join.user_public.signing())
        .ok_or(Error::FolderMismatch)?;
    let roster = set.fold(vault_id, &anchor);
    check_join(join, &roster)?;
    Ok(Some((roster, anchor.to_bytes())))
}

/// Entries and anchor from `join` into a new vault file.
pub(crate) fn store_membership(
    tx: &rusqlite::Connection,
    join: &JoinInfo,
    vault_id: VaultId,
) -> Result<()> {
    if let Some((_, anchor)) = join_roster(join, vault_id)? {
        for e in join.entries.iter().filter(|e| e.vault_id == vault_id) {
            put_entry(tx, &e.hash()?, &e.to_cbor()?, true)?;
        }
        set_meta(tx, ANCHOR, &anchor.as_slice())?;
    }
    Ok(())
}

/// Id of the one vault in a shared folder (or vault directory), for choosing a local path
/// before [`Vault::join_shared`].
///
/// # Errors
/// [`Error::FolderVaults`] unless exactly one vault is there.
pub fn folder_vault_id(folder: &Path) -> Result<VaultId> {
    Ok(locate(folder)?.1)
}

/// Every vault of a shared folder as its own `<folder>/<vault id>` directory, sorted by id;
/// only `folder` if it is one vault's directory. Each directory works with [`Vault::join`]
/// and [`Vault::join_shared`].
///
/// # Errors
/// [`Error::FolderVaults`]`(0)` if no vault is there; I/O errors.
pub fn folder_vaults(folder: &Path) -> Result<Vec<(VaultId, PathBuf)>> {
    match locate(folder) {
        Ok((root, id)) => Ok(vec![(id, FolderTransport::vault_directory(&root, id)?)]),
        Err(Error::FolderVaults(n)) if n > 1 => Ok(FolderTransport::vaults(folder)?
            .into_iter()
            .map(|id| (id, folder.join(id.to_string())))
            .collect()),
        Err(e) => Err(e),
    }
}

impl Vault {
    /// [`Vault::join`] from a folder holding one or several vaults: the first (by id) that
    /// opens with this password and Secret Key, i.e. a vault of this account. A new device
    /// joins the folder's other vaults afterwards with [`Vault::join_shared`].
    ///
    /// # Errors
    /// [`Error::Unlock`] if none opens; as [`Vault::join`].
    pub fn join_any(
        folder: &Path,
        local_path: &Path,
        password: &SecretString,
        secret_key: &SecretKey,
    ) -> Result<Self> {
        Self::join_any_with_report(folder, local_path, password, secret_key).map(|(vault, _)| vault)
    }

    /// Like [`Self::join_any`], also returning the first exchange's per-log results.
    ///
    /// # Errors
    /// As for [`Self::join_any`].
    pub fn join_any_with_report(
        folder: &Path,
        local_path: &Path,
        password: &SecretString,
        secret_key: &SecretKey,
    ) -> Result<(Self, SyncReport)> {
        let mut locked = false;
        for (_, dir) in folder_vaults(folder)? {
            match Self::join_with_report(&dir, local_path, password, secret_key) {
                // Another account's vault, or a directory without a join file.
                Err(Error::Unlock) => locked = true,
                Err(Error::FolderVaults(_)) => {}
                other => return other,
            }
        }
        Err(if locked {
            Error::Unlock
        } else {
            Error::FolderVaults(0)
        })
    }

    pub(super) fn verify_join(&self, join: &JoinInfo, roster: Option<&Roster>) -> Result<()> {
        match roster {
            Some(r) => check_join(join, r),
            None => join
                .verify(self.user.signing())
                .map_err(|_| Error::FolderMismatch),
        }
    }

    /// Join file with this device's revocations, entries and key epoch; `None` if this account
    /// may not sign one (not the creator, not an owner).
    pub(crate) fn build_join(
        &self,
        existing: &JoinInfo,
        revocations: Vec<DeviceRevocation>,
    ) -> Result<Option<JoinInfo>> {
        let me = self.header.user_id();
        let roster = self.roster()?;
        let mut info = match &roster {
            None => self.header.join_info(&self.keys.user)?,
            Some(r) if r.genesis_user == me => self.header.join_info(&self.keys.user)?,
            Some(r) => {
                if r.active(&me).map(|m| m.role) != Some(Role::Owner) {
                    return Ok(None);
                }
                let Some(keys) = &r.keys else {
                    return Ok(None);
                };
                let mut info = existing.clone();
                if let Some(wrap) = keys.wrap_for(&r.genesis_user) {
                    info.wrapped_vault_key = wrap.to_vec();
                    info.wrapped_index_key.clone_from(&keys.index_key);
                    info.epoch = keys.epoch;
                    info.retired.clone_from(&keys.retired);
                }
                info.signer = Some(me);
                info
            }
        };
        info.revocations = revocations;
        info.entries = self.membership()?.entries().cloned().collect();
        info.checkpoint = self.checkpoint_reference(existing.checkpoint)?;
        info.checkpoint_acks = if info.checkpoint == existing.checkpoint {
            existing.checkpoint_acks.clone()
        } else {
            Vec::new()
        };
        info.sign(self.keys.user.signing_key())?;
        Ok(Some(info))
    }

    /// Join a vault of this account, or one shared with it, through a folder: new local
    /// vault at `local_path` with this account (`self`, unlocked with `kek`), then sync.
    /// The account's own vaults (created on another device, shared or not) open with the KEK.
    ///
    /// # Errors
    /// [`Error::NotMember`] unless the vault lists this account; [`Error::FolderMismatch`] on
    /// a join file not signed by the vault's creator or an owner; as [`Vault::join`].
    pub fn join_shared(&self, kek: &Kek, folder: &Path, local_path: &Path) -> Result<Self> {
        self.join_shared_with_report(kek, folder, local_path)
            .map(|(vault, _)| vault)
    }

    /// Like [`Self::join_shared`], also returning the first exchange's per-log results.
    ///
    /// # Errors
    /// As for [`Self::join_shared`].
    pub fn join_shared_with_report(
        &self,
        kek: &Kek,
        folder: &Path,
        local_path: &Path,
    ) -> Result<(Self, SyncReport)> {
        crate::members::operation_log::run("join_shared", || {
            let (root, vault_id) = locate(folder)?;
            let transport = FolderTransport::open(&root, vault_id)?;
            self.join_shared_from(
                kek,
                &transport,
                vault_id,
                (FOLDER, utf8(&root)?),
                local_path,
            )
        })
    }

    /// [`Vault::join_shared`] from a sync server.
    ///
    /// # Errors
    /// As [`Vault::join_shared`]; network errors.
    pub fn join_shared_server(
        &self,
        kek: &Kek,
        server: &str,
        vault_id: VaultId,
        local_path: &Path,
    ) -> Result<Self> {
        self.join_shared_server_with_report(kek, server, vault_id, local_path)
            .map(|(vault, _)| vault)
    }

    /// Like [`Self::join_shared_server`], also returning the first exchange's per-log results.
    ///
    /// # Errors
    /// As for [`Self::join_shared_server`].
    pub fn join_shared_server_with_report(
        &self,
        kek: &Kek,
        server: &str,
        vault_id: VaultId,
        local_path: &Path,
    ) -> Result<(Self, SyncReport)> {
        crate::members::operation_log::run("join_shared_server", || {
            let transport = ServerTransport::open(server, vault_id)?;
            self.join_shared_from(kek, &transport, vault_id, (SERVER, server), local_path)
        })
    }

    fn join_shared_from(
        &self,
        kek: &Kek,
        transport: &dyn Transport,
        vault_id: VaultId,
        (key, location): (&str, &str),
        local_path: &Path,
    ) -> Result<(Self, SyncReport)> {
        if local_path.try_exists().unwrap_or(true) {
            return Err(Error::Exists(local_path.to_path_buf()));
        }
        let join = transport.read_join()?.ok_or(Error::FolderVaults(0))?;
        let joined = if join.user_id == self.header.user_id() {
            // This account created it (shared or not): open it like `Vault::join`, with the
            // KEK instead of password + Secret Key.
            Header::join_with_kek(&join, vault_id, kek)?
        } else {
            let (roster, _) = join_roster(&join, vault_id)?.ok_or(Error::NotMember)?;
            roster
                .active(&self.header.user_id())
                .ok_or(Error::NotMember)?;
            let keys = roster.keys.as_ref().ok_or(Error::NotMember)?;
            self.header.member_of(kek, vault_id, keys)?
        };
        if let Some(dir) = local_path.parent().filter(|d| !d.as_os_str().is_empty()) {
            std::fs::create_dir_all(dir).map_err(|source| Error::Io {
                op: "create vault directory",
                source,
            })?;
        }
        Self::install_join(local_path, &join, vault_id, (key, location), joined)
    }
}
