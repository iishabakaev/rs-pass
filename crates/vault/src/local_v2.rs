//! A single-owner local file with mandatory V2 signatures. Neither the V1
//! session nor its account, synchronization and recovery paths can open it.

mod header;
mod recovery;
mod revisions;

use std::cell::RefCell;
use std::path::{Path, PathBuf};

use rs_pass_crypto::{KdfParams, SecretKey, signature_v2::Signature};
use rs_pass_model::{IndexTier, Item, ItemId, VaultId};
use rs_pass_sync_proto::v2::{MAX_RECORD, VerifiedRevision};
use secrecy::SecretString;

use crate::index::Index;
use crate::store::{Store, v2};
use crate::{EmergencyKitV2, Error, Result, Revision, RootPinV2, Scope};
use header::Keys;
use revisions::Observed;

/// An unlocked V2 file. Drop to erase the session keys. Each operation opens
/// the named file again so a replacement cannot redirect writes to an old handle.
pub struct LocalVaultV2 {
    path: PathBuf,
    id: v2::Identity,
    keys: Keys,
    observed: RefCell<Observed>,
    #[cfg(feature = "test-util")]
    fail_fast_on_busy: bool,
}

impl std::fmt::Debug for LocalVaultV2 {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("LocalVaultV2(..)")
    }
}

impl LocalVaultV2 {
    /// Create an independent vault at an unused path. Deliver and flush the
    /// kit in the callback. Its receipt alone does not confirm installation.
    ///
    /// # Errors
    /// Occupied path, key or signature failure, failed delivery or storage error.
    ///
    /// # Panics
    /// The HPKE provider can panic on OS randomness failure during encapsulation,
    /// before reserving the path or delivering the kit.
    pub fn create_with_kit_delivery(
        path: &Path,
        password: &SecretString,
        deliver: impl FnOnce(&EmergencyKitV2) -> Result<()>,
    ) -> Result<(Self, EmergencyKitV2)> {
        Self::create_with(path, password, KdfParams::V1, deliver)
    }

    /// Use the reduced test KDF and retain the kit in memory.
    ///
    /// # Errors
    /// As for [`Self::create_with_kit_delivery`].
    #[cfg(feature = "test-util")]
    pub fn create_for_tests(
        path: &Path,
        password: &SecretString,
    ) -> Result<(Self, EmergencyKitV2)> {
        Self::create_with_kit_delivery_for_tests(path, password, |_| Ok(()))
    }

    /// Exercise delivery with the reduced test KDF.
    ///
    /// # Errors
    /// As for [`Self::create_with_kit_delivery`].
    #[cfg(feature = "test-util")]
    pub fn create_with_kit_delivery_for_tests(
        path: &Path,
        password: &SecretString,
        deliver: impl FnOnce(&EmergencyKitV2) -> Result<()>,
    ) -> Result<(Self, EmergencyKitV2)> {
        let (mut vault, kit) =
            Self::create_with(path, password, KdfParams::insecure_for_tests(), deliver)?;
        vault.fail_fast_on_busy = true;
        Ok((vault, kit))
    }

    fn create_with(
        path: &Path,
        password: &SecretString,
        params: KdfParams,
        deliver: impl FnOnce(&EmergencyKitV2) -> Result<()>,
    ) -> Result<(Self, EmergencyKitV2)> {
        if path.try_exists().unwrap_or(false) {
            return Err(Error::Exists(path.to_path_buf()));
        }
        let (id, keys, kit) = header::generate(path, password, params)?;
        let store = Store::create_v2_exclusive(path, |tx| {
            deliver(&kit)?;
            v2::initialize(tx, &id)
        })?;
        Ok((Self::start(&store, id, keys)?, kit))
    }

    /// Open using a kit kept independently of the file. The pin identifies the
    /// original owner and vault. An older valid copy has the same pin.
    ///
    /// # Errors
    /// Incorrect unlock inputs, unsupported profile, invalid identity or
    /// revision, or storage error. Never retries through the legacy reader.
    pub fn unlock(
        path: &Path,
        password: &SecretString,
        secret_key: &SecretKey,
        pin: &RootPinV2,
    ) -> Result<Self> {
        let store = Store::open_v2(path)?;
        let id = v2::identity(store.conn())?;
        let keys = header::unlock(&id, password, secret_key, pin)?;
        Self::start(&store, id, keys)
    }

    fn start(store: &Store, id: v2::Identity, keys: Keys) -> Result<Self> {
        let mut vault = Self::session(store.path(), id, keys);
        let observed = vault.scan(store.conn(), |_, _| Ok(()))?;
        *vault.observed.get_mut() = observed;
        Ok(vault)
    }

    fn session(path: &Path, id: v2::Identity, keys: Keys) -> Self {
        Self {
            path: path.to_path_buf(),
            id,
            keys,
            observed: RefCell::default(),
            #[cfg(feature = "test-util")]
            fail_fast_on_busy: false,
        }
    }

    #[must_use]
    pub fn id(&self) -> VaultId {
        self.id.scope.vault_id()
    }

    /// Append a signed version. Preserve creation time, trash state and
    /// attachments of an existing item, even after a concurrent edit.
    /// Use [`Self::edit_current`] for an interactive edit based on a specific version.
    ///
    /// # Errors
    /// A purged item, oversized record, verification, encryption or storage failure.
    pub fn put(&mut self, item: Item) -> Result<()> {
        self.append(item, None)
    }

    /// Read an active item, release the reader while the caller edits, then
    /// require the exact same signed revision under the writer lock.
    ///
    /// # Errors
    /// [`Error::EditConflict`] if the item changed or the edit changed its ID.
    /// A missing or trashed item, a callback error or a failed write aborts the edit.
    pub fn edit_current<E: From<Error>>(
        &mut self,
        id: ItemId,
        edit: impl FnOnce(&mut Item) -> Result<(), E>,
    ) -> Result<(), E> {
        let (mut item, signature) = self.current(id)?;
        if item.deleted_at.is_some() {
            return Err(Error::NotFound(id).into());
        }
        edit(&mut item)?;
        if item.id != id {
            return Err(Error::EditConflict.into());
        }
        self.append(item, Some(&signature)).map_err(Into::into)
    }

    fn append(&mut self, item: Item, expected: Option<&Signature>) -> Result<()> {
        let size = minicbor::len(&item);
        if size > MAX_RECORD {
            return Err(Error::TooLarge(size));
        }
        let mut store = Store::open_v2(&self.path)?;
        #[cfg(feature = "test-util")]
        if self.fail_fast_on_busy {
            store.conn().busy_timeout(std::time::Duration::ZERO)?;
        }
        let observed = store.write_v2(&self.id, |tx| {
            let mut current = None;
            let mut matched = expected.is_none();
            let mut next = self.scan(tx, |revision, latest| {
                if latest && revision.record().id == item.id {
                    matched = expected.is_none_or(|base| revision.signature() == base);
                    current = Some(self.keys.state(revision)?);
                }
                Ok(())
            })?;
            if !matched {
                return Err(Error::EditConflict);
            }
            let signed = self
                .keys
                .edit(item, current, next.clock(), self.id.key_epoch)?;
            next.include(&signed);
            Ok((signed, next))
        })?;
        *self.observed.get_mut() = observed;
        Ok(())
    }

    /// Current index tiers sorted by title, then ID. Secret tiers stay sealed.
    ///
    /// # Errors
    /// Any failed identity, revision or index check, or storage failure.
    pub fn list(&self, scope: Scope) -> Result<Vec<IndexTier>> {
        let mut index = Index::default();
        self.read(|revision, latest| {
            if latest && !revision.record().deleted {
                index.insert(self.keys.tier(revision)?);
            }
            Ok(())
        })?;
        Ok(index.list(scope))
    }

    /// Read the current item, including trash.
    ///
    /// # Errors
    /// [`Error::NotFound`], a failed verification or a storage error.
    pub fn get(&self, id: ItemId) -> Result<Item> {
        self.current(id).map(|(item, _)| item)
    }

    fn current(&self, id: ItemId) -> Result<(Item, Signature)> {
        let mut current = None;
        self.read(|revision, latest| {
            if latest && revision.record().id == id {
                current = Some((
                    self.keys.state(revision)?.item,
                    revision.signature().clone(),
                ));
            }
            Ok(())
        })?;
        current.ok_or(Error::NotFound(id))
    }

    /// All earlier versions of this item, newest first. The current version
    /// is excluded even when two edits have the same visible contents.
    ///
    /// # Errors
    /// As for [`Self::get`], including failures on historical rows.
    pub fn history(&self, id: ItemId) -> Result<Vec<Revision>> {
        let mut history = Vec::new();
        let mut found = false;
        self.read(|revision, latest| {
            let r = revision.record();
            if r.id == id {
                if latest {
                    found = !r.deleted;
                } else if found && !r.deleted {
                    history.push(Revision {
                        hlc: r.hlc,
                        device: r.device,
                        item: self.keys.state(revision)?.item,
                    });
                }
            }
            Ok(())
        })?;
        found.then_some(history).ok_or(Error::NotFound(id))
    }

    fn read(&self, visit: impl FnMut(&VerifiedRevision, bool) -> Result<()>) -> Result<()> {
        let store = Store::open_v2(&self.path)?;
        let observed = self.scan(store.conn(), visit)?;
        self.observed.replace(observed);
        Ok(())
    }
}

#[cfg(test)]
mod tests;
