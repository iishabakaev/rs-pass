//! Backup and restore of a vault file (`docs/product/sync.md` § Backup). A backup is a
//! consistent copy of the file: same encryption, same device, opens with the same password
//! and Secret Key.

use std::fs::{self, File};
use std::io::{self, Read};
use std::path::{Path, PathBuf};

use tempfile::NamedTempFile;

use crate::header::Header;
use crate::members::operation_log::cause;
use crate::store::{Store, set_meta};
use crate::sync::{RESTORED, history};
use crate::{Error, Result, SyncMethod, Vault, VaultFile};

pub(crate) const HOTP_BACKUP: &str = "hotp.backup";

/// Write a consistent copy of the vault at `vault` to `to` (must not exist), without
/// unlocking: safe while another process uses the vault. Mode 0600 on Unix.
///
/// # Errors
/// [`Error::Exists`] if `to` exists; [`Error::Format`] if `vault` is not a vault; storage
/// errors, including a legacy server address that must first be migrated by unlocking.
pub fn backup(vault: &Path, to: &Path) -> Result<VaultFile> {
    run("backup", || backup_file(vault, to))
}

fn backup_file(vault: &Path, to: &Path) -> Result<VaultFile> {
    if to.try_exists().unwrap_or(true) {
        return Err(Error::Exists(to.to_path_buf()));
    }
    let store = Store::open(vault)?;
    Header::read(&store)?;
    // A locked copy cannot encrypt a legacy server address under the account key.
    if Vault::legacy_server(&store)? {
        return Err(Error::Io {
            op: "back up legacy vault",
            source: io::Error::other(
                "unlock this vault to protect its server address before backup",
            ),
        });
    }
    let destination = Store::new_destination(to)?;
    let target = destination.to_str().ok_or(Error::Format)?;
    store.conn().execute("VACUUM INTO ?1", [target])?;
    restrict(&destination)?;
    let copy = Store::open(&destination)?;
    crate::store::set_meta(copy.conn(), HOTP_BACKUP, &true)?;
    crate::travel::clear(copy.conn())?;
    let mut file = Vault::peek(&destination)?;
    file.path = to.to_path_buf();
    Ok(file)
}

/// Put the backup `from` at `to`. An existing file at `to` is kept as
/// `<to>.before-restore` (which must not exist). Unlock accepting the older state
/// (`Vault::guard_rollback(store, true)`), then sync to recover published history.
/// Unpublished edits after the backup remain in the replaced file.
///
/// # Errors
/// [`Error::Format`] unless `from` is a separate copy of the same vault.
/// [`Error::Exists`] if the `.before-restore` name is taken. Storage and I/O errors
/// include filesystems that cannot retain the original via a hard link.
pub fn restore(from: &Path, to: &Path) -> Result<VaultFile> {
    run("restore", || {
        restore_file(from, to, |_| Ok(())).map(|(file, _)| file)
    })
}

impl VaultFile {
    /// Like [`restore`], also check that the staged copy is the selected vault and
    /// opens with this account's key. Return the path kept by this call, if any.
    ///
    /// # Errors
    /// As [`restore`] and [`Vault::unlock_with_key`].
    pub fn restore_with_key(
        &self,
        to: &Path,
        key: &rs_pass_crypto::Kek,
    ) -> Result<Option<PathBuf>> {
        run("restore", || {
            let (_, kept) = restore_file(&self.path, to, |copy| {
                if (copy.id, copy.account) != (self.id, self.account) {
                    return Err(Error::Format);
                }
                Vault::unlock_with_key(&copy.path, key)?;
                Ok(())
            })?;
            Ok(kept)
        })
    }
}

fn restore_file(
    from: &Path,
    to: &Path,
    check: impl FnOnce(&VaultFile) -> Result<()>,
) -> Result<(VaultFile, Option<PathBuf>)> {
    if to.ends_with("vault.rspass")
        && let Some(data_dir) = to.parent()
    {
        crate::travel::require_inactive(data_dir)?;
    }
    if from == to
        || matches!((from.canonicalize(), to.canonicalize()), (Ok(a), Ok(b)) if a == b)
        || !fs::metadata(from)
            .map_err(io_error("check backup file"))?
            .is_file()
    {
        return Err(Error::Format);
    }
    let source = File::open(from).map_err(io_error("open the backup"))?;
    let staged = stage(source, to)?;
    let mut copy = Vault::peek(staged.path())?;
    crate::travel::ensure_path_available(from, || Ok(copy.id))?;
    crate::travel::ensure_path_available(to, || Ok(copy.id))?;
    mark_restored(&mut Store::open(staged.path())?)?;
    let marked = Vault::peek(staged.path())?;
    if copy != marked {
        return Err(Error::Format);
    }
    check(&copy)?;
    staged
        .as_file()
        .sync_all()
        .map_err(io_error("flush the restored vault"))?;
    let kept = match fs::symlink_metadata(to) {
        Ok(meta) if meta.is_file() => {
            let current = Vault::peek(to)?;
            if (current.id, current.account) != (copy.id, copy.account) {
                return Err(Error::Format);
            }
            Some(replace(staged, to)?)
        }
        Ok(_) => return Err(Error::Exists(to.to_path_buf())),
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            staged
                .persist_noclobber(to)
                .map_err(|e| install_error(to, e.error))?;
            None
        }
        Err(source) => return Err(io_error("check current vault file")(source)),
    };
    copy.path = to.to_path_buf();
    Ok((copy, kept))
}

fn io_error(op: &'static str) -> impl FnOnce(io::Error) -> Error {
    move |source| Error::Io { op, source }
}

fn install_error(path: &Path, source: io::Error) -> Error {
    if source.kind() == io::ErrorKind::AlreadyExists {
        Error::Exists(path.to_path_buf())
    } else {
        io_error("install restored vault")(source)
    }
}

fn stage(mut source: impl Read, to: &Path) -> Result<NamedTempFile> {
    let parent = to
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let mut staged = NamedTempFile::new_in(parent).map_err(io_error("stage the backup"))?;
    restrict(staged.path())?;
    io::copy(&mut source, &mut staged).map_err(io_error("copy the backup"))?;
    Ok(staged)
}

fn replace(staged: NamedTempFile, to: &Path) -> Result<PathBuf> {
    // Reserve the kept name without clobbering it or ever vacating the live path.
    let kept = before_restore(to);
    fs::hard_link(to, &kept).map_err(|e| install_error(&kept, e))?;
    if let Err(e) = staged.persist(to) {
        let _ = fs::remove_file(&kept);
        return Err(io_error("replace the current vault file")(e.error));
    }
    Ok(kept)
}

const SOURCES: [SyncMethod; 3] = [SyncMethod::Folder, SyncMethod::Server, SyncMethod::Direct];

fn configured_sources(store: &Store) -> Result<u8> {
    // The address can be protected separately. Only the presence of the marker matters.
    let mut mask = 0;
    for method in SOURCES {
        if store.conn().query_row(
            "SELECT EXISTS(SELECT 1 FROM meta WHERE key=?1)",
            [method.key()],
            |row| row.get::<_, bool>(0),
        )? {
            mask |= method.bit();
        }
    }
    Ok(mask)
}

fn mark_restored(store: &mut Store) -> Result<()> {
    let valid: bool = store.conn().query_row("PRAGMA quick_check(1)", [], |r| {
        Ok(r.get::<_, String>(0)? == "ok")
    })?;
    if !valid {
        return Err(Error::Format);
    }
    let mut mask = configured_sources(store)?;
    // A newly enabled Direct endpoint without peers has no remote history to recover.
    if store.meta::<bool>(history::MIRROR)?.unwrap_or(false) {
        let contacted = store
            .meta::<bool>(history::DIRECT_CONTACT)?
            .unwrap_or(false);
        let paired = store
            .meta::<Vec<u8>>("p2p.peers")?
            .is_some_and(|book| book.len() > 1);
        if !contacted && !paired {
            mask &= !SyncMethod::Direct.bit();
        }
    }
    let tx = store.transaction()?;
    set_meta(&tx, HOTP_BACKUP, &true)?;
    set_meta(&tx, history::RECOVERY, &mask)?;
    // Keep the last known hash: only a continuation of this chain can resume signing.
    set_meta(&tx, RESTORED, &(mask != 0))?;
    tx.commit()?;
    if store.meta::<bool>(HOTP_BACKUP)? != Some(true)
        || store.meta::<u8>(history::RECOVERY)? != Some(mask)
        || store.meta::<bool>(RESTORED)? != Some(mask != 0)
    {
        return Err(Error::Format);
    }
    Ok(())
}

impl Vault {
    /// Sources that still need to confirm this device's published history.
    /// A completed check does not rule out errors reading other devices' logs.
    ///
    /// # Errors
    /// Storage errors reading recovery state.
    pub fn restore_pending(&self) -> Result<Vec<SyncMethod>> {
        if !self.sync_recovering()? {
            return Ok(Vec::new());
        }
        let mask = match self.store.meta::<u8>(history::RECOVERY)? {
            Some(mask) => mask,
            None => configured_sources(&self.store)?, // Legacy single-transport restore.
        };
        Ok(SOURCES
            .into_iter()
            .filter(|method| mask & method.bit() != 0)
            .collect())
    }
}

fn run<T>(operation: &'static str, action: impl FnOnce() -> Result<T>) -> Result<T> {
    tracing::debug!(operation, "vault file operation started");
    let result = action();
    match &result {
        Ok(_) => tracing::debug!(operation, "vault file operation succeeded"),
        Err(error) => tracing::warn!(
            operation,
            cause = cause(error),
            "vault file operation failed"
        ),
    }
    result
}

/// Where [`restore`] keeps the file it replaces.
#[must_use]
pub fn before_restore(path: &Path) -> PathBuf {
    let mut name = path.as_os_str().to_owned();
    name.push(".before-restore");
    PathBuf::from(name)
}

#[cfg_attr(
    not(unix),
    expect(clippy::unnecessary_wraps, reason = "fails only on unix")
)]
fn restrict(path: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).map_err(
            |source| Error::Io {
                op: "set backup permissions",
                source,
            },
        )?;
    }
    #[cfg(not(unix))]
    let _ = path;
    Ok(())
}

#[cfg(test)]
mod tests;
