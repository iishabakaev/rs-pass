//! Unlocked vault: create, unlock, read and write items.

use std::borrow::Cow;
use std::collections::HashMap;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use rs_pass_crypto::{KdfParams, Kek, SecretKey, VerifyingKey};
use rs_pass_model::{DeviceId, Hlc, IndexTier, Item, ItemId, Timestamp, VaultId};
use rs_pass_sync_proto::{ItemState, Stamp};
use secrecy::SecretString;

use crate::header::{Header, Unlocked};
use crate::index::Index;
use crate::record::{Author, RecordKeys, SignedRecord};
use crate::store::Store;
use crate::{EmergencyKit, Error, Result, Revision, Scope};

/// Unlocked vault. Keys and decrypted index are zeroized on drop; drop = lock.
#[derive(Debug)]
pub struct Vault {
    pub(crate) store: Store,
    pub(crate) management_only: bool,
    pub(crate) author: Author,
    pub(crate) keys: RecordKeys,
    pub(crate) devices: HashMap<DeviceId, VerifyingKey>,
    pub(crate) index: Index,
    pub(crate) clock: Hlc,
    /// Public user keys (certificate checks, join file).
    pub(crate) user: rs_pass_crypto::UserPublicKey,
    pub(crate) header: Header,
    /// Rollback guard store, once `guard_rollback` was called.
    pub(crate) head: Option<crate::rollback::HeadGuard>,
    /// Account KEK (zeroized on drop with the rest).
    pub(crate) kek: rs_pass_crypto::Kek,
    /// [`Vault::times`] cache, memory only.
    pub(crate) times: Option<std::sync::Arc<HashMap<ItemId, crate::ItemTimes>>>,
    /// Latest records read by the last [`Self::load_index`], kept (ciphertext only) until the
    /// first [`Vault::times`] opens them.
    pub(crate) unopened: Option<Vec<SignedRecord>>,
    pub(crate) member_cache: crate::members::MemberCache,
}

impl Vault {
    /// Create a new vault file at `path` with a fresh Secret Key, user keyset and vault key.
    ///
    /// # Errors
    /// [`Error::Exists`] if `path` exists; storage or crypto errors.
    pub fn create(path: &Path, password: &SecretString) -> Result<(Self, EmergencyKit)> {
        Self::create_with_kit_delivery(path, password, |_| Ok(()))
    }

    /// Like [`Self::create`], but deliver the kit after reserving the path and before
    /// writing the vault header. Delivery alone does not imply a successful commit.
    ///
    /// # Errors
    /// As [`Self::create`], or the delivery error.
    pub fn create_with_kit_delivery(
        path: &Path,
        password: &SecretString,
        deliver: impl FnOnce(&EmergencyKit) -> Result<()>,
    ) -> Result<(Self, EmergencyKit)> {
        Self::create_with(path, password, KdfParams::V1, deliver)
    }

    /// [`Self::create`] with reduced KDF cost for tests.
    ///
    /// # Errors
    /// As [`Self::create`].
    #[cfg(feature = "test-util")]
    pub fn create_for_tests(path: &Path, password: &SecretString) -> Result<(Self, EmergencyKit)> {
        Self::create_with(path, password, KdfParams::insecure_for_tests(), |_| Ok(()))
    }

    fn create_with(
        path: &Path,
        password: &SecretString,
        params: KdfParams,
        deliver: impl FnOnce(&EmergencyKit) -> Result<()>,
    ) -> Result<(Self, EmergencyKit)> {
        if path.try_exists().unwrap_or(true) {
            return Err(Error::Exists(path.to_path_buf()));
        }
        let (header, unlocked, secret_key, device) = Header::generate(password, params)?;
        let kit = EmergencyKit {
            secret_key,
            vault_id: header.vault_id,
            vault_path: path.to_path_buf(),
            created: now(),
        };
        Store::create_exclusive(path, |mut store| {
            deliver(&kit)?;
            let tx = store.transaction()?;
            header.write(&tx)?;
            crate::store::add_device(&tx, &device)?;
            tx.commit()?;
            let mut vault = Self::open_session(store, header, unlocked)?;
            vault.name_personal()?;
            Ok((vault, kit))
        })
    }

    /// # Errors
    /// [`Error::Unlock`] on wrong password or Secret Key; [`Error::Format`] if not a vault;
    /// [`Error::Integrity`] if a stored record fails verification.
    pub fn unlock(path: &Path, password: &SecretString, secret_key: &SecretKey) -> Result<Self> {
        let store = Store::open(path)?;
        let header = Header::read(&store)?;
        let unlocked = header.open(&store, &header.kek(password, secret_key)?)?;
        Self::open_session(store, header, unlocked)
    }

    /// Checked KEK of the vault at `path`, for an OS hardware-bound store (biometric unlock).
    /// Costs one Argon2id run.
    ///
    /// # Errors
    /// As [`Self::unlock`], without record verification.
    pub fn unlock_key(path: &Path, password: &SecretString, secret_key: &SecretKey) -> Result<Kek> {
        let header = Header::read(&Store::open_metadata(path)?)?;
        let kek = header.kek(password, secret_key)?;
        header.check_kek(&kek)?;
        Ok(kek)
    }

    /// Unlock with a KEK from [`Self::unlock_key`]; no Argon2id run.
    ///
    /// # Errors
    /// [`Error::Unlock`] if `kek` does not open this vault; otherwise as [`Self::unlock`].
    pub fn unlock_with_key(path: &Path, kek: &Kek) -> Result<Self> {
        let store = Store::open(path)?;
        let header = Header::read(&store)?;
        let unlocked = header.open(&store, kek)?;
        Self::open_session(store, header, unlocked)
    }

    /// Vault id from the header, without unlocking (to look up a stored Secret Key).
    ///
    /// # Errors
    /// [`Error::Format`] if not a vault; storage errors.
    pub fn peek_id(path: &Path) -> Result<VaultId> {
        Ok(Header::read(&Store::open_metadata(path)?)?.vault_id)
    }

    /// Open the Personal account anchor with a verified key. A hidden anchor holds account
    /// credentials only and never reads its item index.
    ///
    /// # Errors
    /// Invalid credentials or storage errors.
    pub fn unlock_account_anchor(path: &Path, kek: &Kek) -> Result<Self> {
        let store = Store::open_metadata(path)?;
        let header = Header::read(&store)?;
        let hidden = match crate::travel::ensure_available(&store) {
            Ok(()) => false,
            Err(Error::TravelHidden) if path.ends_with("vault.rspass") => true,
            Err(error) => return Err(error),
        };
        let unlocked = header.open(&store, kek)?;
        Self::prepare_session(store, header, unlocked, hidden)
    }

    /// Check account credentials using only the header, even in travel mode.
    ///
    /// # Errors
    /// Invalid credentials or storage errors.
    pub fn verify_account_key(path: &Path, kek: &Kek) -> Result<()> {
        Header::read(&Store::open_metadata(path)?)?.check_kek(kek)?;
        Ok(())
    }

    pub(crate) fn open_session(store: Store, header: Header, unlocked: Unlocked) -> Result<Self> {
        Self::prepare_session(store, header, unlocked, false)
    }

    fn prepare_session(
        store: Store,
        header: Header,
        unlocked: Unlocked,
        management_only: bool,
    ) -> Result<Self> {
        let mut vault = Self {
            user: unlocked.user,
            author: Author {
                vault: header.vault_id,
                device: header.device_id,
            },
            clock: Hlc::default(),
            store,
            management_only,
            keys: unlocked.keys,
            devices: unlocked.devices,
            index: Index::default(),
            header,
            head: None,
            kek: unlocked.kek,
            times: None,
            unopened: None,
            member_cache: crate::members::MemberCache::default(),
        };
        if !management_only {
            vault.clock = vault.committed_head()?;
            vault.load_index()?;
            if Self::legacy_server(&vault.store)? {
                // Migrate only after unlocking and verifying the existing records.
                let _address =
                    zeroize::Zeroizing::new(vault.sync_server()?.ok_or(Error::NotAttached)?);
            }
            tracing::debug!(vault = %vault.author.vault, device = %vault.author.device, "unlocked");
        }
        Ok(vault)
    }

    /// Index from the stored records, signatures checked (batch). Resets the times cache.
    pub(crate) fn load_index(&mut self) -> Result<()> {
        let (index, latest) = self.snapshot()?;
        self.use_snapshot(index, latest);
        Ok(())
    }

    /// The tiers and their ciphertexts always come from the same SQLite statement.
    pub(crate) fn snapshot(&self) -> Result<(Index, Vec<SignedRecord>)> {
        self.check_travel()?;
        let latest = self.store.latest(self.author.vault)?;
        let devices = self.authors_for(&latest)?;
        crate::record::verify_stored(&latest, |s| devices.get(&s.record.device))?;
        let keys = &self.keys;
        let index = Index::build(&latest, |signed| {
            (!signed.record.deleted)
                .then(|| signed.open_index(keys))
                .transpose()
        })?;
        Ok((index, latest))
    }

    pub(crate) fn use_snapshot(&mut self, index: Index, latest: Vec<SignedRecord>) {
        self.index = index;
        // Every item is in `unopened`: nothing changed since for the times cache.
        self.index.take_changed();
        self.times = None;
        self.unopened = Some(latest);
    }

    /// Clock and index again in line with the store after a batch rollback.
    pub(crate) fn rolled_back(&mut self) -> Result<()> {
        self.clock = self.committed_head()?;
        self.load_index()
    }

    /// KEK of this vault's account, for [`Vault::create_vault`] and [`Vault::join_shared`]
    /// without running Argon2id again. Never leaves the device.
    #[must_use]
    pub fn kek(&self) -> &rs_pass_crypto::Kek {
        &self.kek
    }

    #[must_use]
    pub fn id(&self) -> VaultId {
        self.author.vault
    }

    /// Decrypted index tiers, sorted by title.
    ///
    /// # Errors
    /// The vault is hidden by travel mode, or its travel policy cannot be read.
    pub fn list(&self, scope: Scope) -> Result<Vec<IndexTier>> {
        self.check_travel()?;
        Ok(self.index.list(scope))
    }

    /// [`Self::list`] without copies.
    pub fn tiers(&self, scope: Scope) -> impl Iterator<Item = &IndexTier> {
        self.index.tiers(scope)
    }

    /// Index tier of one item (trash included).
    #[must_use]
    pub fn tier(&self, id: ItemId) -> Option<&IndexTier> {
        self.index.get(id)
    }

    /// Whether the item is in this vault (trash included).
    #[must_use]
    pub fn has_item(&self, id: ItemId) -> bool {
        self.index.get(id).is_some()
    }

    /// Items outside trash whose URLs match the web page `page`, best first, as
    /// [`rs_pass_autofill::rank`] over [`Self::list`] (item URLs parsed once per unlock).
    #[must_use]
    pub fn rank(&self, page: &str) -> Vec<(&IndexTier, rs_pass_autofill::MatchKind)> {
        self.index.rank(page)
    }

    /// Case-insensitive fuzzy match over index-tier text (title, username, URLs, tags, passkey
    /// sites and user names, card brand and last 4 digits, `OpenBao` address); every word must
    /// match.
    ///
    /// # Errors
    /// As [`Self::list`].
    pub fn search(&self, query: &str, scope: Scope) -> Result<Vec<IndexTier>> {
        self.check_travel()?;
        Ok(self.index.search(query, scope))
    }

    /// # Errors
    /// [`Error::NotFound`]; [`Error::Integrity`] on tampering; storage errors.
    pub fn get(&self, id: ItemId) -> Result<Item> {
        Ok(self.current_revision(id)?.item)
    }

    /// The current item (including trash) and the exact signed record version.
    /// Compare both `hlc` and `device` when confirming a selection with [`Self::edit_current`].
    ///
    /// # Errors
    /// As for [`Self::get`].
    pub fn current_revision(&self, id: ItemId) -> Result<Revision> {
        self.check_travel()?;
        let (state, stamp) = self.current_state(id)?;
        Ok(Revision {
            item: state.item,
            hlc: stamp.hlc,
            device: stamp.device,
        })
    }

    pub(crate) fn current_state(&self, id: ItemId) -> Result<(ItemState, Stamp)> {
        let signed = self
            .latest(id)?
            .filter(|s| !s.record.deleted)
            .ok_or(Error::NotFound(id))?;
        let stamp = Stamp {
            hlc: signed.record.hlc,
            device: signed.record.device,
        };
        let tier = signed.open_index(&self.keys)?;
        Ok((signed.open_state(&self.keys, &tier)?, stamp))
    }

    /// Insert or update. On update the previous version becomes a [`crate::Revision`].
    /// The vault sets `vault_id` and `modified`; `created` and trash state of an
    /// existing item are kept (trash state changes only via [`Self::trash`] / [`Self::restore`]).
    /// A replaced login password goes to `password_history`; custom fields without an id get one.
    ///
    /// # Errors
    /// [`Error::NotFound`] for a purged ID, a write refusal, or a storage or crypto error.
    pub fn put(&mut self, item: Item) -> Result<()> {
        self.batch(|vault| {
            vault.check_writable()?;
            let current = match vault.latest(item.id)? {
                Some(signed) if signed.record.deleted => return Err(Error::NotFound(item.id)),
                Some(signed) => {
                    Some(signed.open_state(&vault.keys, &signed.open_index(&vault.keys)?)?)
                }
                None if vault.has_item(item.id) => return Err(Error::NotFound(item.id)),
                None => None,
            };
            vault.put_fields(current, item)
        })
    }

    /// Edit the latest active item under the writer lock. The callback receives the
    /// signed revision's clock and device. An error aborts the edit, `Ok(None)` skips it
    /// without a revision, and `Ok(Some(value))` returns the value after commit.
    /// The same field and password history rules as [`Self::put`] apply.
    ///
    /// # Errors
    /// [`Error::NotFound`] for a missing or trashed item, a write refusal, an error
    /// from the callback, or a storage or crypto error.
    pub fn edit_current<T>(
        &mut self,
        id: ItemId,
        edit: impl FnOnce(&mut Item, Hlc, DeviceId) -> Result<Option<T>>,
    ) -> Result<Option<T>> {
        self.batch(|vault| {
            vault.check_writable()?;
            let (current, stamp) = vault.current_state(id)?;
            if current.item.deleted_at.is_some() {
                return Err(Error::NotFound(id));
            }
            let mut item = current.item.clone();
            let result = edit(&mut item, stamp.hlc, stamp.device)?;
            if result.is_some() {
                vault.put_fields(Some(current), item)?;
            } else {
                vault.index.insert(current.item.index_tier());
            }
            Ok(result)
        })
    }

    fn put_fields(&mut self, current: Option<ItemState>, mut item: Item) -> Result<()> {
        item.vault_id = self.author.vault;
        item.modified = now();
        item.assign_custom_ids();
        if let Some(state) = &current {
            let current = &state.item;
            self.clock = self.clock.max(state.stamp().hlc);
            item.attachments.clone_from(&current.attachments);
            item.created = current.created;
            item.deleted_at = current.deleted_at;
            item.record_password_change(current);
        } else {
            item.deleted_at = None;
        }
        self.write_from(current, item)
    }

    /// Mutate the current item under the database writer lock. Publish the result only
    /// after committing the revision, even when another local session is open.
    pub(crate) fn edit_active<T>(
        &mut self,
        id: ItemId,
        edit: impl FnOnce(&mut Item) -> Result<T>,
    ) -> Result<T> {
        self.edit_active_state(id, |_, next| edit(&mut next.item))
    }

    pub(crate) fn edit_active_state<T>(
        &mut self,
        id: ItemId,
        edit: impl FnOnce(&Self, &mut ItemState) -> Result<T>,
    ) -> Result<T> {
        use rusqlite::{Transaction, TransactionBehavior};
        // Borrow only the connection: no index or clock changes until the commit succeeds.
        // IMMEDIATE reserves the writer before reading, including for stale open sessions.
        let tx = Transaction::new_unchecked(self.store.conn(), TransactionBehavior::Immediate)?;
        self.check_writable()?;
        let current = self.state(id)?.ok_or(Error::NotFound(id))?;
        if current.item.deleted_at.is_some() {
            return Err(Error::NotFound(id));
        }
        let mut next = current.clone();
        let result = edit(self, &mut next)?;
        next.item.modified = crate::session::now();
        let wall = u64::try_from(next.item.modified.0).unwrap_or_default();
        let hlc = self.clock.max(self.committed_head()?).tick(wall);
        let hotp = next.hotp().cloned();
        let mut state = current.touch(next.item, self.stamp(hlc))?;
        state.set_hotp(hotp);
        let signed = SignedRecord::seal(&self.keys, self.author, hlc, &state)?;
        self.store.insert(&signed)?;
        tx.commit()?;
        self.clock = hlc;
        self.index.insert(state.item.index_tier());
        Ok(result)
    }

    /// Append a new signed revision of `item` as stored, and refresh the index.
    /// Fields that changed against the current version get this write's stamp.
    #[cfg(test)]
    pub(crate) fn write(&mut self, item: Item) -> Result<()> {
        self.check_writable()?;
        let current = self.state(item.id)?;
        self.write_from(current, item)
    }

    /// Write against `current` (from [`Self::state`]), after
    /// [`Self::check_writable`].
    pub(crate) fn write_from(&mut self, current: Option<ItemState>, item: Item) -> Result<()> {
        let hlc = self.tick();
        let stamp = self.stamp(hlc);
        let state = match current {
            Some(current) => current.touch(item, stamp)?,
            None => ItemState::new(item, stamp),
        };
        self.store_state(hlc, &state)
    }

    /// Seal `state` as a new own record at `hlc` and refresh the index.
    pub(crate) fn store_state(&mut self, hlc: Hlc, state: &ItemState) -> Result<()> {
        let signed = SignedRecord::seal(&self.keys, self.author, hlc, state)?;
        self.store.insert(&signed)?;
        self.index.insert(state.item.index_tier());
        Ok(())
    }

    /// Current state of an item; `None` if unknown or purged.
    pub(crate) fn state(&self, id: ItemId) -> Result<Option<ItemState>> {
        let Some(latest) = self.latest(id)? else {
            return Ok(None);
        };
        if latest.record.deleted {
            return Ok(None);
        }
        let index = latest.open_index(&self.keys)?;
        latest.open_state(&self.keys, &index).map(Some)
    }

    pub(crate) fn stamp(&self, hlc: Hlc) -> Stamp {
        Stamp {
            hlc,
            device: self.author.device,
        }
    }

    pub(crate) fn tick(&mut self) -> Hlc {
        self.clock = self.clock.tick(wall_ms());
        self.clock
    }

    /// Newest record of one item (tombstone included), verified.
    pub(crate) fn latest(&self, id: ItemId) -> Result<Option<SignedRecord>> {
        let Some(latest) = self.store.latest_of(self.author.vault, id)? else {
            return Ok(None);
        };
        self.verify(&latest)?;
        Ok(Some(latest))
    }

    /// Verified records of one item, newest first.
    pub(crate) fn records(&self, id: ItemId) -> Result<Vec<SignedRecord>> {
        self.check_travel()?;
        let records = self.store.item(self.author.vault, id)?;
        let devices = self.authors_for(&records)?;
        for signed in &records {
            let author = devices
                .get(&signed.record.device)
                .ok_or(Error::Integrity(id))?;
            signed.verify(author)?;
        }
        Ok(records)
    }

    /// Another session may have committed the author's first log. Apply the
    /// same certificate checks as unlock, keeping already pinned keys.
    fn authors_for(
        &self,
        records: &[SignedRecord],
    ) -> Result<Cow<'_, HashMap<DeviceId, VerifyingKey>>> {
        let mut devices = Cow::Borrowed(&self.devices);
        if records
            .iter()
            .any(|r| !devices.contains_key(&r.record.device))
        {
            let certified =
                self.with_authority(|auth| crate::header::trusted_devices(&self.store, auth))??;
            for (id, key) in certified {
                devices.to_mut().entry(id).or_insert(key);
            }
        }
        Ok(devices)
    }

    pub(crate) fn verify(&self, signed: &SignedRecord) -> Result<()> {
        let devices = self.authors_for(std::slice::from_ref(signed))?;
        let author = devices
            .get(&signed.record.device)
            .ok_or(Error::Integrity(signed.record.id))?;
        signed.verify(author)
    }
}

/// Advance the local clock past a remote one (HLC receive rule).
pub(crate) fn observe(clock: Hlc, remote: Hlc) -> Hlc {
    clock.observe(remote, wall_ms())
}

pub(crate) fn now() -> Timestamp {
    Timestamp(i64::try_from(wall_ms()).unwrap_or(i64::MAX))
}

fn wall_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}
