//! Several vaults of one account: local files, names, listing, deleting from this device
//! (`docs/tech/sharing.md` § Accounts and vault files).

use std::path::{Path, PathBuf};

use rs_pass_crypto::Kek;
use rs_pass_model::VaultId;

use crate::header::Header;
use crate::store::{Store, set_meta};
use crate::{Error, Result, SecretKeyStore, Vault};

const NAME: &str = "vault.name";
const PERSONAL: &str = "Personal";

/// Vault file found by [`vaults_in`], read without unlocking.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VaultFile {
    pub path: PathBuf,
    pub id: VaultId,
    /// Local name (never synced).
    pub name: String,
    /// Account (user id) the file belongs to.
    pub account: [u8; 16],
}

/// `<data dir>/vaults/<vault_id>.rspass`: where further vaults of the account live.
#[must_use]
pub fn vault_path_in(data_dir: &Path, id: VaultId) -> PathBuf {
    data_dir.join("vaults").join(format!("{id}.rspass"))
}

/// The personal vault (`vault.rspass`) and every `vaults/*.rspass` in `data_dir`, personal
/// first, then by name. Unreadable files are skipped.
///
/// # Errors
/// Listing `vaults/` fails for another reason than not existing.
pub fn vaults_in(data_dir: &Path) -> Result<Vec<VaultFile>> {
    let mut paths = vec![data_dir.join("vault.rspass")];
    match std::fs::read_dir(data_dir.join("vaults")) {
        Ok(entries) => paths.extend(
            entries
                .filter_map(|e| Some(e.ok()?.path()))
                .filter(|p| p.extension().is_some_and(|x| x == "rspass")),
        ),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(source) => {
            return Err(Error::Io {
                op: "list vaults",
                source,
            });
        }
    }
    let mut out: Vec<VaultFile> = paths
        .into_iter()
        .filter(|p| p.is_file())
        .filter_map(|path| Vault::peek(&path).ok())
        .collect();
    let personal = data_dir.join("vault.rspass");
    out.sort_by(|a, b| {
        (a.path != personal, &a.name, a.id).cmp(&(b.path != personal, &b.name, b.id))
    });
    Ok(out)
}

/// The vault in `data_dir` whose name equals `query` (case-insensitive), else whose id
/// starts with it; `None` if none or several ids match.
///
/// # Errors
/// [`Error::AmbiguousVault`] if several vaults have that name; as [`vaults_in`].
pub fn find_vault_in(data_dir: &Path, query: &str) -> Result<Option<VaultFile>> {
    let query = query.trim();
    let all = vaults_in(data_dir)?;
    let mut named: Vec<&VaultFile> = all
        .iter()
        .filter(|v| v.name.eq_ignore_ascii_case(query))
        .collect();
    match named.len() {
        0 => {}
        1 => return Ok(named.pop().cloned()),
        _ => {
            return Err(Error::AmbiguousVault {
                name: query.to_owned(),
                ids: named.iter().map(|v| v.id).collect(),
            });
        }
    }
    let mut by_id = all
        .into_iter()
        .filter(|v| !query.is_empty() && v.id.to_string().starts_with(query));
    Ok(match (by_id.next(), by_id.next()) {
        (Some(one), None) => Some(one),
        _ => None,
    })
}

/// Only include the named file, its SQLite sidecars and recognized V1 copies
/// of the same vault. A prefix alone can also name an independent V2 file.
pub(crate) fn account_files(path: &Path, expected: Option<VaultId>) -> Result<Vec<PathBuf>> {
    let io = |source| Error::Io {
        op: "list account files",
        source,
    };
    let mut files = Vec::new();
    let id = match path.symlink_metadata() {
        Ok(meta) if !meta.is_file() => return Err(Error::NotDeletable),
        Ok(_) => {
            let id = match Store::inspect_v1_id(path) {
                // Starting over can still preserve a damaged personal file.
                Err(Error::Format) if expected.is_none() => None,
                result => Some(result?),
            };
            if expected.is_some() && id != expected {
                return Err(Error::NotDeletable);
            }
            files.push(path.to_path_buf());
            id
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => expected,
        Err(e) => return Err(io(e)),
    };
    let name = path
        .file_name()
        .ok_or(Error::NotDeletable)?
        .as_encoded_bytes();
    let dir = path.parent().ok_or(Error::NotDeletable)?;
    for entry in std::fs::read_dir(dir).map_err(io)? {
        let entry = entry.map_err(io)?;
        let filename = entry.file_name();
        let Some(suffix) = filename
            .as_encoded_bytes()
            .strip_prefix(name)
            .and_then(|bytes| std::str::from_utf8(bytes).ok())
        else {
            continue;
        };
        if !suffix.is_empty()
            && entry.file_type().map_err(io)?.is_file()
            && Store::v1_companion(&entry.path(), suffix, id)
        {
            files.push(entry.path());
        }
    }
    Ok(files)
}

fn remove_vault_files(data_dir: &Path, id: VaultId) -> Result<()> {
    let io = |source: std::io::Error| Error::Io {
        op: "delete vault file",
        source,
    };
    for path in account_files(&vault_path_in(data_dir, id), Some(id))? {
        match std::fs::remove_file(path) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(io(e)),
            _ => {}
        }
    }
    Ok(())
}

fn default_name(id: VaultId) -> String {
    format!("Vault {}", &id.to_string()[..8])
}

impl Vault {
    /// Hold a second reader so a cross-vault move fails at this file's COMMIT.
    ///
    /// # Errors
    /// SQLite could not open the file or start the read transaction.
    #[cfg(feature = "test-util")]
    pub fn block_commit_for_tests(&self) -> Result<impl Drop + use<>> {
        self.store.conn().busy_timeout(std::time::Duration::ZERO)?;
        let reader = rusqlite::Connection::open(self.store.path())?;
        reader.execute_batch("BEGIN; SELECT count(*) FROM records;")?;
        Ok(reader)
    }

    /// Id and local name of the vault at `path`, without unlocking.
    ///
    /// # Errors
    /// [`Error::Format`] if not a vault; storage errors.
    pub fn peek(path: &Path) -> Result<VaultFile> {
        let store = Store::open(path)?;
        let header = Header::read(&store)?;
        let id = header.vault_id;
        let name = store
            .meta::<String>(NAME)?
            .unwrap_or_else(|| default_name(id));
        Ok(VaultFile {
            path: path.to_path_buf(),
            id,
            name,
            account: header.user_id(),
        })
    }

    /// Local name of this vault.
    ///
    /// # Errors
    /// Storage errors.
    pub fn name(&self) -> Result<String> {
        Ok(self
            .store
            .meta::<String>(NAME)?
            .unwrap_or_else(|| default_name(self.id())))
    }

    /// # Errors
    /// Storage errors.
    pub fn set_name(&mut self, name: &str) -> Result<()> {
        set_meta(self.store.conn(), NAME, &name.trim())
    }

    pub(crate) fn name_personal(&mut self) -> Result<()> {
        self.set_name(PERSONAL)
    }

    /// New, empty vault of this account at [`vault_path_in`]`(data_dir, id)`: opens with the
    /// same master password and Secret Key. `kek` from [`Vault::unlock_key`] (or a biometric
    /// store) for this vault.
    ///
    /// # Errors
    /// [`Error::Unlock`] if `kek` does not open this vault; storage errors.
    pub fn create_vault(&self, kek: &Kek, data_dir: &Path, name: &str) -> Result<Self> {
        let id = VaultId::new_random();
        let path = vault_path_in(data_dir, id);
        if path.try_exists().unwrap_or(true) {
            return Err(Error::Exists(path));
        }
        let (header, unlocked, device) = self.header.sibling(kek, id)?;
        let path = path.as_path();
        if let Some(dir) = path.parent().filter(|d| !d.as_os_str().is_empty()) {
            std::fs::create_dir_all(dir).map_err(|source| Error::Io {
                op: "create vault directory",
                source,
            })?;
        }
        let mut store = Store::create(path)?;
        let written = store.transaction().and_then(|tx| {
            header.write(&tx)?;
            crate::store::add_device(&tx, &device)?;
            set_meta(&tx, NAME, &name.trim())?;
            Ok(tx.commit()?)
        });
        if let Err(e) = written {
            drop(store);
            let _ = std::fs::remove_file(path);
            return Err(e);
        }
        Self::open_session(store, header, unlocked)
    }

    /// Whether [`Self::delete_local`] deletes this vault: a further vault of the account at
    /// [`vault_path_in`]`(data_dir, id)`, never the personal one.
    #[must_use]
    pub fn deletable_in(&self, data_dir: &Path) -> bool {
        let (path, expected) = (self.store.path(), vault_path_in(data_dir, self.id()));
        path == expected
            || matches!((path.canonicalize(), expected.canonicalize()), (Ok(a), Ok(b)) if a == b)
    }

    /// Delete this vault from this device: its file and the copies kept beside it, its locked
    /// index, and its Secret Key and rollback head in `keys` (`None`: no key store in use).
    /// Nothing changes on its sync folder, server or other devices; changes not synced yet
    /// are lost. Membership stays ([`Self::leave`] first to leave a shared vault).
    ///
    /// # Errors
    /// A non-deletable, replaced or unreadable vault, an I/O failure or a key store error.
    pub fn delete_local(
        mut self,
        data_dir: &Path,
        keys: Option<&dyn SecretKeyStore>,
    ) -> Result<()> {
        if !self.deletable_in(data_dir) {
            return Err(Error::NotDeletable);
        }
        let id = self.id();
        // Closed before deleting, without recording the rollback head again on drop.
        self.head = None;
        drop(self);
        remove_vault_files(data_dir, id)?;
        crate::remove_locked_index(data_dir, id)?;
        crate::yubikey::forget(data_dir, id)?;
        keys.map_or(Ok(()), |k| k.forget(id))
    }
}
