//! Recreate a vault nobody can repair (its only owner frozen by concurrent successions,
//! `docs/tech/sharing.md` § Rekey): a new vault with the same items and members; the old one
//! is detached and read-only.

use std::path::Path;

use rs_pass_crypto::Kek;
use rs_pass_model::VaultId;
use rs_pass_sync_proto::membership::{MemberKey, Role};

use crate::store::set_meta;
use crate::{Error, Result, Scope, Vault};

/// Meta key: id of the vault that replaced this one.
const ARCHIVED_TO: &str = "archived.to";

/// Outcome of [`Vault::recreate`].
#[derive(Debug)]
pub struct Recreated {
    /// The new vault, not attached to any transport yet.
    pub vault: Vault,
    /// Items copied (trash included).
    pub items: usize,
    /// Members invited to the new vault with their old role; they join it again.
    pub members: Vec<(MemberKey, Role)>,
}

impl Vault {
    /// New vault of this account in `data_dir` with the same name, every item (all
    /// revisions, trash included) and the other current members invited with their roles.
    /// This vault is then detached from sync, refuses writes ([`Self::archived_to`]) and is
    /// renamed `<name> (archived)`.
    /// Items are copied, not moved: a frozen member cannot write here.
    ///
    /// # Errors
    /// [`Error::NotOwner`] unless this account owns the vault (frozen or not);
    /// [`Error::ReadOnly`] if already archived; as [`Self::create_vault`] and
    /// [`Self::share`].
    pub fn recreate(&mut self, kek: &Kek, data_dir: &Path) -> Result<Recreated> {
        crate::members::operation_log::run("recreate", || {
            if self.archived_to()?.is_some() {
                return Err(Error::ReadOnly);
            }
            let me = self.header.user_id();
            let members = match self.roster()? {
                None => Vec::new(),
                Some(roster) => {
                    if roster.member(&me).map(|m| m.role) != Some(Role::Owner) {
                        return Err(Error::NotOwner);
                    }
                    roster
                        .members
                        .into_values()
                        .filter(|m| !m.removed && m.key.user_id != me)
                        .map(|m| (m.key, m.role))
                        .collect()
                }
            };
            let name = self.name()?;
            let mut vault = self.create_vault(kek, data_dir, &name)?;
            let items = self.copy_all(&mut vault)?;
            for (key, role) in &members {
                vault.share(key.clone(), *role)?;
            }
            self.sync_detach()?;
            set_meta(self.store.conn(), ARCHIVED_TO, vault.id().as_bytes())?;
            self.set_name(&format!("{name} (archived)"))?;
            Ok(Recreated {
                vault,
                items,
                members,
            })
        })
    }

    /// Rescue every version, including trash, into an empty local sibling. Neither
    /// source records nor their history are removed. A failed batch leaves no copies.
    ///
    /// # Errors
    /// Attached source or destination, foreign account, occupied destination, or copy errors.
    pub fn rescue_local(&self, target: &mut Vault) -> Result<()> {
        if self.syncs()? || target.syncs()? {
            return Err(Error::AlreadyAttached);
        }
        if self.header.user_id() != target.header.user_id() || self.id() == target.id() {
            return Err(Error::Format);
        }
        if !target.list(Scope::All)?.is_empty() {
            return Err(Error::Exists(target.store.path().to_owned()));
        }
        self.copy_all(target).map(drop)
    }

    fn copy_all(&self, target: &mut Vault) -> Result<usize> {
        let items = self.list(Scope::All)?;
        target.batch(|target| {
            for item in &items {
                self.copy_item(item.id, target)?;
            }
            Ok(items.len())
        })
    }

    /// The vault that replaced this one ([`Self::recreate`]); then this one is read-only.
    ///
    /// # Errors
    /// Storage errors.
    pub fn archived_to(&self) -> Result<Option<VaultId>> {
        let Some(bytes) = self.store.meta::<Vec<u8>>(ARCHIVED_TO)? else {
            return Ok(None);
        };
        let bytes: [u8; 16] = bytes.try_into().map_err(|_| Error::Format)?;
        Ok(Some(VaultId::from_bytes(bytes)))
    }
}
