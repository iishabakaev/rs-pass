//! Device-local visibility policy, stored in the Personal vault's SQLite metadata.

use std::path::Path;

use rs_pass_crypto::Kek;
use rs_pass_model::VaultId;
use rusqlite::{Connection, OpenFlags, OptionalExtension, Transaction, TransactionBehavior};

use crate::header::Header;
use crate::store::{Store, set_meta};
use crate::{Error, Result, Vault, vaults_in};

const SELECTION: &str = "travel.selection.v1";

/// Vault IDs hidden in this profile, or empty with travel mode off.
///
/// # Errors
/// Storage errors or an invalid policy.
pub fn hidden(data_dir: &Path) -> Result<Vec<VaultId>> {
    let path = data_dir.join("vault.rspass");
    if !path.try_exists().map_err(|source| Error::Io {
        op: "read travel policy",
        source,
    })? {
        return Ok(Vec::new());
    }
    let conn = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
    conn.busy_timeout(std::time::Duration::from_secs(5))?;
    selection(&conn)
}

fn selection(conn: &Connection) -> Result<Vec<VaultId>> {
    let bytes: Option<Vec<u8>> = conn
        .query_row("SELECT value FROM meta WHERE key = ?1", [SELECTION], |r| {
            r.get(0)
        })
        .optional()?;
    bytes.map_or_else(
        || Ok(Vec::new()),
        |bytes| minicbor::decode(&bytes).map_err(|_| Error::Format),
    )
}

/// Start travel mode for selected vaults, authenticated by the Personal vault KEK.
///
/// # Errors
/// Invalid credentials, selection or storage, or another trip is already active.
pub fn enable(data_dir: &Path, kek: &Kek, ids: &[VaultId]) -> Result<()> {
    let store = Store::open_metadata(&data_dir.join("vault.rspass"))?;
    let header = Header::read(&store)?;
    header.check_kek(kek)?;
    if !selection(store.conn())?.is_empty() {
        return Err(Error::TravelActive);
    }
    let files = vaults_in(data_dir)?;
    if ids.is_empty()
        || ids.iter().any(|id| {
            !files
                .iter()
                .any(|file| file.id == *id && file.account == header.user_id())
        })
    {
        return Err(Error::TravelSelection);
    }
    let mut ids = ids.to_vec();
    ids.sort_unstable();
    ids.dedup();
    let policy = minicbor::to_vec(&ids).map_err(|_| Error::Format)?;
    let tx = Transaction::new_unchecked(store.conn(), TransactionBehavior::Immediate)?;
    Header::read(&store)?.check_kek(kek)?;
    if !selection(&tx)?.is_empty() {
        return Err(Error::TravelActive);
    }
    set_meta(&tx, SELECTION, &policy)?;
    tx.commit()?;
    Ok(())
}

/// Recover all selected vaults after authenticating with the Personal vault KEK.
///
/// # Errors
/// Invalid credentials or storage errors.
pub fn disable(data_dir: &Path, kek: &Kek) -> Result<()> {
    let store = Store::open_metadata(&data_dir.join("vault.rspass"))?;
    let tx = Transaction::new_unchecked(store.conn(), TransactionBehavior::Immediate)?;
    Header::read(&store)?.check_kek(kek)?;
    clear(&tx)?;
    tx.commit()?;
    Ok(())
}

pub(crate) fn clear(conn: &Connection) -> Result<()> {
    conn.execute("DELETE FROM meta WHERE key = ?1", [SELECTION])?;
    Ok(())
}

pub(crate) fn ensure_available(store: &Store) -> Result<()> {
    ensure_path_available(store.path(), || Ok(Header::read(store)?.vault_id))
}

pub(crate) fn ensure_path_available(path: &Path, id: impl Fn() -> Result<VaultId>) -> Result<()> {
    let canonical = path.canonicalize().ok();
    for path in std::iter::once(path).chain(canonical.as_deref().filter(|p| *p != path)) {
        let Some(parent) = path.parent() else {
            continue;
        };
        let data_dir = if parent.ends_with("vaults") {
            let Some(data_dir) = parent.parent() else {
                continue;
            };
            data_dir
        } else if path.ends_with("vault.rspass") {
            parent
        } else {
            continue;
        };
        let hidden = hidden(data_dir)?;
        if !hidden.is_empty() && hidden.contains(&id()?) {
            return Err(Error::TravelHidden);
        }
    }
    Ok(())
}

/// Require travel mode to be off before replacing or rekeying account files.
///
/// # Errors
/// A trip is active or the travel policy cannot be read.
pub fn require_inactive(data_dir: &Path) -> Result<()> {
    if hidden(data_dir)?.is_empty() {
        Ok(())
    } else {
        Err(Error::TravelActive)
    }
}

impl Vault {
    /// Recheck the travel policy on a vault held by a long-lived process.
    ///
    /// # Errors
    /// A hidden vault or unavailable policy.
    pub fn check_travel(&self) -> Result<()> {
        if self.management_only {
            return Err(Error::TravelHidden);
        }
        ensure_path_available(self.store.path(), || Ok(self.id()))
    }
}
