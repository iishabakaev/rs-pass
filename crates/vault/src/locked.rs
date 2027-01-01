//! Locked suggestions: index tiers read with the device suggest key alone, never the secret
//! tiers (`docs/tech/crypto.md` § Mobile device keys). File: `<data dir>/locked/<vault_id>.index`.

use std::collections::HashSet;
use std::io::{ErrorKind, Write as _};
use std::path::{Path, PathBuf};

use rs_pass_crypto::{Aad, IndexKey, SuggestKey, open, open_locked_index, seal_locked_index};
use rs_pass_model::{IndexTier, ItemId, ItemType, Record, VaultId};
use rs_pass_sync_proto::Authority;
use secrecy::ExposeSecret;

use crate::header::Header;
use crate::header::trusted_devices;
use crate::index::Index;
use crate::store::Store;
use crate::{Error, Result, Scope, Vault};

const DIR: &str = "locked";

fn index_path(data_dir: &Path, id: VaultId) -> PathBuf {
    data_dir.join(DIR).join(format!("{id}.index"))
}

impl Vault {
    /// Seal this vault's index keys (current, then retired newest first) and the user signing
    /// key under `key` into `<data_dir>/locked/<vault_id>.index`, replacing an older file.
    ///
    /// # Errors
    /// Crypto errors; [`Error::Io`] if the file cannot be written.
    /// Removes the file instead when this vault is kept out of locked suggestions
    /// ([`Self::set_suggest_while_locked`]).
    pub fn store_locked_index(&self, data_dir: &Path, key: &SuggestKey) -> Result<()> {
        self.check_travel()?;
        if !self.suggest_while_locked()? {
            return remove_locked_index(data_dir, self.id());
        }
        let mut keys: Vec<&IndexKey> = Vec::with_capacity(1 + self.keys.retired.len());
        keys.push(&self.keys.index);
        keys.extend(self.keys.retired.iter().map(|r| &r.index));
        let blob = seal_locked_index(key, self.id().as_bytes(), self.user.signing(), &keys)?;
        write_private(&index_path(data_dir, self.id()), &blob).map_err(|source| Error::Io {
            op: "write locked index",
            source,
        })
    }
}

impl Vault {
    /// Index tiers in `scope` that a [`LockedVault`] of this vault shows: without logins hidden
    /// while locked. One query and, per login, one index-tier open under the index keys; no
    /// signature checks (done at unlock), no secret tiers.
    ///
    /// # Errors
    /// Storage errors.
    pub fn locked_tiers(&self, scope: Scope) -> Result<Vec<&IndexTier>> {
        let mut keys: Vec<&IndexKey> = Vec::with_capacity(1 + self.keys.retired.len());
        keys.push(&self.keys.index);
        keys.extend(self.keys.retired.iter().map(|r| &r.index));
        let is_login = |id| {
            self.index
                .get(id)
                .is_some_and(|t| t.item_type == ItemType::Login)
        };
        let latest = self.store.latest(self.id())?;
        let logins: Vec<&Record> = latest
            .iter()
            .map(|signed| &signed.record)
            .filter(|r| !r.deleted && is_login(r.id))
            .collect();
        let hidden: HashSet<ItemId> = crate::parallel::chunks(&logins, |part| {
            Ok(part
                .iter()
                .filter(|r| !under_index_key(r, &keys))
                .map(|r| r.id)
                .collect::<Vec<_>>())
        })?
        .into_iter()
        .flatten()
        .collect();
        Ok(self
            .index
            .tiers(scope)
            .filter(|t| !hidden.contains(&t.id))
            .collect())
    }
}

/// The record's index tier opens under one of `keys` (else it is under the item key: hidden
/// while locked).
fn under_index_key(record: &Record, keys: &[&IndexKey]) -> bool {
    let aad = Aad::item_index(
        record.vault_id.as_bytes(),
        record.id.as_bytes(),
        &crate::record::record_revision(record),
    );
    keys.iter().any(|k| open(*k, &record.index, &aad).is_ok())
}

/// Meta key: `false` keeps this vault out of locked suggestions on this device.
const SUGGEST_LOCKED: &str = "settings.suggest_while_locked";

impl Vault {
    /// Whether this vault's logins are suggested while it is locked (default yes; this device).
    ///
    /// # Errors
    /// Storage errors.
    pub fn suggest_while_locked(&self) -> Result<bool> {
        Ok(self.store.meta::<bool>(SUGGEST_LOCKED)?.unwrap_or(true))
    }

    /// Keep this vault in or out of locked suggestions. Off takes effect at the next
    /// [`Self::store_locked_index`], which then deletes its locked index.
    ///
    /// # Errors
    /// Storage errors.
    pub fn set_suggest_while_locked(&mut self, on: bool) -> Result<()> {
        crate::store::set_meta(self.store.conn(), SUGGEST_LOCKED, &on)
    }
}

/// Delete the locked index of `vault_id`; absent is fine.
///
/// # Errors
/// [`Error::Io`] if an existing file cannot be removed.
pub fn remove_locked_index(data_dir: &Path, vault_id: VaultId) -> Result<()> {
    ignore_missing(std::fs::remove_file(index_path(data_dir, vault_id)))
}

/// Delete every locked index of the data dir ("Suggest while locked" off).
///
/// # Errors
/// [`Error::Io`] if an existing directory cannot be removed.
pub fn remove_all_locked_indexes(data_dir: &Path) -> Result<()> {
    ignore_missing(std::fs::remove_dir_all(data_dir.join(DIR)))
}

fn ignore_missing(result: std::io::Result<()>) -> Result<()> {
    match result {
        Err(e) if e.kind() != ErrorKind::NotFound => Err(Error::Io {
            op: "remove locked index",
            source: e,
        }),
        _ => Ok(()),
    }
}

/// Owner-only file in an owner-only directory, via temp file + fsync + rename.
pub(crate) fn write_private(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    if let Some(dir) = path.parent() {
        let mut builder = std::fs::DirBuilder::new();
        builder.recursive(true);
        #[cfg(unix)]
        std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
        builder.create(dir)?;
    }
    let mut tmp = path.as_os_str().to_owned();
    tmp.push(".tmp");
    let tmp = PathBuf::from(tmp);
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    let mut file = options.open(&tmp)?;
    #[cfg(unix)]
    file.set_permissions(std::os::unix::fs::PermissionsExt::from_mode(0o600))?;
    file.write_all(bytes)?;
    file.sync_all()?;
    std::fs::rename(&tmp, path)
}

/// Read-only view of a locked vault: verified, decrypted index tiers. Wiped on drop.
#[derive(Debug)]
pub struct LockedVault {
    id: VaultId,
    index: Index,
}

impl LockedVault {
    /// Unwrap the locked index of the vault at `vault_path`, check device certificates and
    /// record signatures as an unlock does, decrypt the index tiers.
    /// A vault opted out on this device returns an empty view even if an older wrap remains.
    ///
    /// # Errors
    /// [`Error::Io`] if no locked index exists; [`Error::Unlock`] on a wrong suggest key or a
    /// tampered file; [`Error::Integrity`] if a record fails verification; [`Error::Format`]
    /// if not a vault.
    pub fn open(vault_path: &Path, data_dir: &Path, key: &SuggestKey) -> Result<Self> {
        let store = Store::open(vault_path)?;
        let id = Header::read(&store)?.vault_id;
        let blob = std::fs::read(index_path(data_dir, id)).map_err(|source| Error::Io {
            op: "read locked index",
            source,
        })?;
        // Device-local opt-out takes effect even when an older sealed file still exists.
        if !store.meta::<bool>(SUGGEST_LOCKED)?.unwrap_or(true) {
            return Ok(Self {
                id,
                index: Index::default(),
            });
        }
        let (user, keys) = open_locked_index(key, id.as_bytes(), &blob).map_err(|e| match e {
            rs_pass_crypto::Error::Decrypt | rs_pass_crypto::Error::Format => Error::Unlock,
            other => Error::Crypto(other),
        })?;
        let roster = crate::members::load_roster(&store, id)?;
        let auth: &dyn Authority = match &roster {
            Some(r) => r,
            None => &user,
        };
        let devices = trusted_devices(&store, auth)?;
        let latest = store.latest(id)?;
        crate::record::verify_stored(&latest, |s| devices.get(&s.record.device))?;
        // `None` from `open_tier`: hidden while locked (index under the item key).
        let index = Index::build(&latest, |signed| {
            if signed.record.deleted {
                return Ok(None);
            }
            open_tier(&signed.record, &keys)
        })?;
        Ok(Self { id, index })
    }

    #[must_use]
    pub fn id(&self) -> VaultId {
        self.id
    }

    /// Index tiers in `scope`, sorted by title.
    #[must_use]
    pub fn list(&self, scope: Scope) -> Vec<IndexTier> {
        self.index.list(scope)
    }

    /// [`Self::list`] without copies.
    pub fn tiers(&self, scope: Scope) -> impl Iterator<Item = &IndexTier> {
        self.index.tiers(scope)
    }

    /// As [`Vault::rank`].
    #[must_use]
    pub fn rank(&self, page: &str) -> Vec<(&IndexTier, rs_pass_autofill::MatchKind)> {
        self.index.rank(page)
    }

    /// Fuzzy search as [`Vault::search`].
    #[must_use]
    pub fn search(&self, query: &str, scope: Scope) -> Vec<IndexTier> {
        self.index.search(query, scope)
    }
}

/// Index tier under the first index key that opens it (committing AEAD); `None` if none
/// does (signatures were checked, so: an item hidden while locked).
fn open_tier(record: &Record, keys: &[IndexKey]) -> Result<Option<IndexTier>> {
    let aad = Aad::item_index(
        record.vault_id.as_bytes(),
        record.id.as_bytes(),
        &crate::record::record_revision(record),
    );
    let Some(plain) = keys.iter().find_map(|k| open(k, &record.index, &aad).ok()) else {
        return Ok(None);
    };
    let tier = IndexTier::from_cbor(plain.expose_secret())?;
    if tier.id != record.id {
        return Err(Error::Integrity(record.id));
    }
    Ok(Some(tier))
}
