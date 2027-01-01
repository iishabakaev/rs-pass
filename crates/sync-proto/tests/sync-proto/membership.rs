//! Membership log fold (`docs/tech/sharing.md` § Fold).

mod roles;
mod succession;

use rs_pass_crypto::{SigningKey, UserKeyset};
use rs_pass_model::{DeviceId, Timestamp, VaultId};
use rs_pass_sync_proto::membership::{Entry, EntryHash, MemberKey, Membership, Op};
use rs_pass_sync_proto::{DeviceCert, DeviceLabel, Result};

pub(crate) struct User {
    pub(crate) id: [u8; 16],
    pub(crate) keys: UserKeyset,
}

impl User {
    pub(crate) fn new(tag: u8) -> Result<Self> {
        Ok(Self {
            id: [tag; 16],
            keys: UserKeyset::generate()?,
        })
    }

    pub(crate) fn key(&self) -> Result<MemberKey> {
        Ok(MemberKey {
            user_id: self.id,
            public: self.keys.public_key()?,
        })
    }

    pub(crate) fn sign(&self, vault: VaultId, parents: Vec<EntryHash>, op: Op) -> Result<Entry> {
        Entry::sign(
            self.keys.signing_key(),
            vault,
            parents,
            self.id,
            op,
            Timestamp(1),
        )
    }

    pub(crate) fn cert(&self, device: DeviceId, key: &SigningKey) -> Result<DeviceCert> {
        DeviceCert::issue_as(
            self.keys.signing_key(),
            Some(self.id),
            device,
            &key.verifying_key(),
            Timestamp(1),
            DeviceLabel::this_platform(None),
        )
    }
}

pub(crate) struct Log {
    pub(crate) vault: VaultId,
    pub(crate) set: Membership,
}

impl Log {
    /// Creator `a` with genesis.
    pub(crate) fn new(a: &User) -> Result<(Self, EntryHash)> {
        let vault = VaultId::new_random();
        let genesis = a.sign(vault, Vec::new(), Op::Genesis(a.key()?))?;
        let hash = genesis.hash()?;
        let set = Membership::from_entries([genesis])?;
        Ok((Self { vault, set }, hash))
    }

    pub(crate) fn add(&mut self, by: &User, parents: Vec<EntryHash>, op: Op) -> Result<EntryHash> {
        let entry = by.sign(self.vault, parents, op)?;
        let hash = entry.hash()?;
        self.set.insert(entry)?;
        Ok(hash)
    }

    pub(crate) fn head(&self) -> Vec<EntryHash> {
        self.set.heads()
    }

    pub(crate) fn roster(&self, creator: &User) -> rs_pass_sync_proto::membership::Roster {
        self.set
            .fold(self.vault, &creator.keys.signing_key().verifying_key())
    }
}
