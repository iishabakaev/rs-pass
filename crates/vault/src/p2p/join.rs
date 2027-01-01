//! Pairing and joining a vault from a peer (`docs/tech/sync.md` § P2P transport).

use std::path::Path;

use minicbor::{Decode, Encode};
use rs_pass_crypto::{Kek, SecretKey};
use rs_pass_model::{SecretText, VaultId};
use rs_pass_sync_p2p::PeerAddr;
use rs_pass_sync_proto::membership::{MemberKey, Role};
use rs_pass_sync_proto::{DeviceCert, JoinInfo};
use secrecy::SecretString;
use zeroize::Zeroizing;

use super::{P2pSettings, PEERS, cbor};
use crate::header::{Header, Unlocked};
use crate::store::{DeviceRow, Store, add_device, add_device_if_new, set_meta};
use crate::sync::{JOIN, P2P};
use crate::{Error, Result, Vault};

#[derive(Encode, Decode)]
#[cbor(map)]
struct Package {
    #[n(0)]
    vault: VaultId,
    #[n(1)]
    #[cbor(with = "minicbor::bytes")]
    join: Vec<u8>,
    #[n(2)]
    /// Own-device offers retain their CBOR text string; member offers omit the account key.
    secret_key: Option<SecretText>,
}

impl Package {
    /// The package for a new vault file at `local_path` joining `vault_id`.
    fn open(bytes: &[u8], vault_id: VaultId, local_path: &Path) -> Result<Self> {
        if local_path.try_exists().unwrap_or(true) {
            return Err(Error::Exists(local_path.to_path_buf()));
        }
        Self::decode(bytes, vault_id)
    }

    fn decode(bytes: &[u8], vault_id: VaultId) -> Result<Self> {
        let package: Self = minicbor::decode(bytes).map_err(|_| Error::Format)?;
        if package.vault != vault_id {
            return Err(Error::Format);
        }
        Ok(package)
    }
}

impl Vault {
    pub(super) fn store_join_if_missing(&mut self) -> Result<()> {
        if self.store.meta::<Vec<u8>>(JOIN)?.is_some() {
            return Ok(());
        }
        let join = self.current_join()?;
        set_meta(self.store.conn(), JOIN, &join.to_cbor()?)
    }

    /// Join file + Secret Key for a pairing offer (`rs_pass_sync_p2p::Node::offer`). Only
    /// for vaults this account created.
    ///
    /// # Errors
    /// [`Error::NotOwner`] for a vault shared with this account; storage errors.
    pub fn pairing_package(&self, secret_key: &SecretKey) -> Result<Zeroizing<Vec<u8>>> {
        if let Some(r) = self.roster()?
            && r.genesis_user != self.header.user_id()
        {
            return Err(Error::NotOwner);
        }
        let package = Package {
            vault: self.id(),
            join: self.current_join()?.to_cbor()?,
            secret_key: Some(SecretText::new(secret_key.to_text())),
        };
        Ok(Zeroizing::new(cbor(&package)?))
    }

    /// Join material for an already invited member, without this account's Secret Key.
    /// The recipient opens the vault with its own unlocked account after code comparison.
    /// This does not add a member or change their role.
    ///
    /// # Errors
    /// [`Error::NotMember`] unless this account is an active member of a shared vault;
    /// [`Error::FolderMismatch`] for an invalid current join file; storage errors.
    pub fn member_pairing_package(&self) -> Result<Zeroizing<Vec<u8>>> {
        let local_roster = self.roster()?.ok_or(Error::NotMember)?;
        local_roster
            .active(&self.header.user_id())
            .ok_or(Error::NotMember)?;
        let join = self.current_join()?;
        if crate::sync::shared::trust_join(&join, &local_roster)?
            != crate::sync::shared::JoinTrust::Current
        {
            return Err(Error::FolderMismatch);
        }
        let (roster, _) =
            crate::sync::shared::join_roster(&join, self.id())?.ok_or(Error::NotMember)?;
        roster
            .active(&self.header.user_id())
            .ok_or(Error::NotMember)?;
        let package = Package {
            vault: self.id(),
            join: join.to_cbor()?,
            secret_key: None,
        };
        Ok(Zeroizing::new(cbor(&package)?))
    }

    /// Check that this device can invite an account into a Direct vault.
    ///
    /// # Errors
    /// The vault is detached, archived, or this account is no longer an owner.
    pub fn check_direct_invitation(&self) -> Result<()> {
        if self.sync_p2p()?.is_none() {
            return Err(Error::NotAttached);
        }
        if self.my_role()? != Some(Role::Owner) {
            return Err(Error::NotOwner);
        }
        self.check_writable()
    }

    /// Add a recipient authenticated by a Direct invitation, returning their signed join
    /// package. Membership and the new epoch commit together before the package leaves.
    ///
    /// # Errors
    /// Only an owner may invite. An existing member needs ordinary member pairing.
    pub fn issue_direct_invitation(
        &mut self,
        recipient: &MemberKey,
        role: Role,
    ) -> Result<Zeroizing<Vec<u8>>> {
        self.store.begin_batch()?;
        let result = self
            .invitation_package(recipient, role)
            .and_then(|package| {
                self.store.end_batch(true)?;
                Ok(package)
            });
        if result.is_err() {
            self.store.end_batch(false)?;
            // Rotation updates the in-memory keys before persisting them.
            let header = Header::read(&self.store)?;
            self.keys = header.open(&self.store, &self.kek)?.keys;
            self.header = header;
        }
        result
    }

    fn invitation_package(
        &mut self,
        recipient: &MemberKey,
        role: Role,
    ) -> Result<Zeroizing<Vec<u8>>> {
        self.check_direct_invitation()?;
        if recipient.user_id == self.member_key().user_id
            || self
                .roster()?
                .is_some_and(|r| r.active(&recipient.user_id).is_some())
        {
            return Err(rs_pass_sync_p2p::Error::Pairing("recipient is already a member").into());
        }
        self.share(recipient.clone(), role)?;
        if !self.roster()?.is_some_and(|r| {
            r.active(&recipient.user_id)
                .is_some_and(|m| &m.key == recipient && m.role == role)
        }) {
            return Err(Error::NotMember);
        }
        self.member_pairing_package()
    }

    /// Admit the device a pairing just set up (its certificate from the joiner).
    ///
    /// # Errors
    /// [`Error::Proto`] / [`Error::Format`] for a certificate this vault does not accept.
    pub fn add_paired_device(&mut self, cert: &[u8]) -> Result<()> {
        let cert = DeviceCert::from_cbor(cert)?;
        self.with_authority(|a| a.certify(&cert))??;
        let row = DeviceRow {
            id: cert.device_id,
            verifying_key: cert.device_key.to_bytes(),
            cert: cert.to_cbor()?,
        };
        add_device_if_new(self.store.conn(), &row)?;
        self.devices.insert(cert.device_id, cert.device_key);
        Ok(())
    }

    /// This device's certificate CBOR (to hand back after pairing).
    ///
    /// # Errors
    /// Storage errors.
    pub fn own_cert_cbor(&self) -> Result<Vec<u8>> {
        Ok(self.own_cert()?.to_cbor()?)
    }

    /// New local vault at `local_path` from a pairing `package` (master password asked by
    /// the caller), in P2P mode with the offering device as first peer. Sync after handing
    /// back [`Vault::own_cert_cbor`]. Returns the vault and its Secret Key (for the key store).
    ///
    /// # Errors
    /// [`Error::Unlock`] on a wrong password; [`Error::Exists`]; [`Error::Format`] on a
    /// package of another vault; [`Error::NotMember`] for a member-only package.
    pub fn join_p2p(
        package: &[u8],
        vault_id: VaultId,
        offerer: PeerAddr,
        local_path: &Path,
        password: &SecretString,
        settings: &P2pSettings,
    ) -> Result<(Self, SecretKey)> {
        let package = Package::open(package, vault_id, local_path)?;
        let text = package.secret_key.as_ref().ok_or(Error::NotMember)?;
        let secret_key = SecretKey::parse(text.expose())?;
        let join = JoinInfo::from_cbor(&package.join)?;
        let joined = Header::join(&join, vault_id, password, &secret_key)?;
        let vault = Self::create_p2p(joined, &join, &package.join, offerer, local_path, settings)?;
        Ok((vault, secret_key))
    }

    /// Reconnect the existing first vault of a repeated account offer. Keep its device
    /// identity and records, authenticate the offered join, and update the peer address.
    ///
    /// # Errors
    /// A member-only package, a different account, or an ineligible local vault.
    pub fn reconnect_p2p(&mut self, package: &[u8], offerer: PeerAddr) -> Result<()> {
        let package = Package::decode(package, self.id())?;
        if package.secret_key.is_none() {
            return Err(Error::NotMember);
        }
        self.reconnect_own_join(package.vault, &package.join, offerer)
    }

    /// [`Vault::join_p2p`] of a further vault of this account (`self`, unlocked with `kek`):
    /// opens with the account key, no password. The Secret Key in the package is not needed.
    ///
    /// # Errors
    /// [`Error::NotMember`] if the vault belongs to another account; as [`Vault::join_p2p`].
    pub fn join_p2p_shared(
        &self,
        kek: &Kek,
        package: &[u8],
        vault_id: VaultId,
        offerer: PeerAddr,
        local_path: &Path,
        settings: &P2pSettings,
    ) -> Result<Self> {
        let package = Package::open(package, vault_id, local_path)?;
        let join = JoinInfo::from_cbor(&package.join)?;
        if join.user_id != self.header.user_id() {
            return Err(Error::NotMember);
        }
        let joined = Header::join_with_kek(&join, vault_id, kek)?;
        Self::create_p2p(joined, &join, &package.join, offerer, local_path, settings)
    }

    /// Pair a vault from a member-only package into this unlocked account. The signed
    /// membership must authorize this account; no account Secret Key comes from the package.
    ///
    /// # Errors
    /// [`Error::NotMember`] if not invited, removed, or the package includes a Secret Key;
    /// [`Error::FolderMismatch`] on an invalid join file; as [`Vault::join_p2p`].
    pub fn join_p2p_member(
        &self,
        kek: &Kek,
        package: &[u8],
        vault_id: VaultId,
        offerer: PeerAddr,
        local_path: &Path,
        settings: &P2pSettings,
    ) -> Result<Self> {
        let package = Package::open(package, vault_id, local_path)?;
        if package.secret_key.is_some() {
            return Err(Error::NotMember);
        }
        let join = JoinInfo::from_cbor(&package.join)?;
        let (roster, _) =
            crate::sync::shared::join_roster(&join, vault_id)?.ok_or(Error::NotMember)?;
        roster
            .active(&self.header.user_id())
            .ok_or(Error::NotMember)?;
        let joined = if join.user_id == self.header.user_id() {
            Header::join_with_kek(&join, vault_id, kek)?
        } else {
            let keys = roster.keys.as_ref().ok_or(Error::NotMember)?;
            self.header.member_of(kek, vault_id, keys)?
        };
        Self::create_p2p(joined, &join, &package.join, offerer, local_path, settings)
    }

    pub(super) fn create_p2p(
        (header, unlocked, device): (Header, Unlocked, DeviceRow),
        join: &JoinInfo,
        join_cbor: &[u8],
        offerer: PeerAddr,
        local_path: &Path,
        settings: &P2pSettings,
    ) -> Result<Self> {
        let vault_id = header.vault_id;
        if let Some(dir) = local_path.parent().filter(|d| !d.as_os_str().is_empty()) {
            std::fs::create_dir_all(dir).map_err(|source| Error::Io {
                op: "create vault directory",
                source,
            })?;
        }
        Store::create_exclusive(local_path, |mut store| {
            let tx = store.transaction()?;
            header.write(&tx)?;
            add_device(&tx, &device)?;
            set_meta(&tx, P2P, &cbor(settings)?)?;
            set_meta(&tx, PEERS, &cbor(&vec![offerer])?)?;
            set_meta(&tx, JOIN, &join_cbor)?;
            crate::sync::shared::store_membership(&tx, join, vault_id)?;
            tx.commit()?;
            Self::open_session(store, header, unlocked)
        })
    }
}
