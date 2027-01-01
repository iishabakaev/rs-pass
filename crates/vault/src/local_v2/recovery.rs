//! Copy only authenticated V2 packets. The source read transaction spans
//! staging, verification and installation under a new name.

use std::fs;
use std::path::{Path, PathBuf};

use rs_pass_crypto::SecretKey;
use rusqlite::Connection;
use secrecy::SecretString;

use super::{LocalVaultV2, Observed, header};
use crate::store::{Store, v2};
use crate::{Error, Result, RootPinV2};

impl LocalVaultV2 {
    /// Write a verified encrypted copy with the same identity and all available
    /// revisions. Keep the original kit separately. Continue editing one file only.
    ///
    /// # Errors
    /// An occupied path, unfinished write, changed or invalid history, or I/O
    /// failure. A late flush or reopen failure can leave the new file in place.
    pub fn backup_to(&self, to: &Path) -> Result<()> {
        let source = Source::new(&self.path)?;
        Store::with_v2_snapshot(&source.path, |tx| self.copy_snapshot(&source, tx, to)).map(drop)
    }

    /// Authenticate a standalone V2 backup with the original kit and open a
    /// verified copy at a new path. An older valid backup has the same pin.
    ///
    /// # Errors
    /// As for [`Self::backup_to`] and [`Self::unlock`]. No V1 fallback, source
    /// replacement, credential reset or synchronization.
    pub fn recover_to(
        from: &Path,
        to: &Path,
        password: &SecretString,
        secret_key: &SecretKey,
        pin: &RootPinV2,
    ) -> Result<Self> {
        let source = Source::new(from)?;
        Store::with_v2_snapshot(&source.path, |tx| {
            let id = v2::identity(tx)?;
            let keys = header::unlock(&id, password, secret_key, pin)?;
            let mut vault = Self::session(&source.path, id, keys);
            let copy = vault.copy_snapshot(&source, tx, to)?;
            vault.path = copy.path().to_path_buf();
            Ok(vault)
        })
    }

    fn copy_snapshot(&self, source: &Source, tx: &Connection, to: &Path) -> Result<Store> {
        check_database(tx)?;
        let (copy, observed) = Store::create_v2_checked(
            to,
            |stage| {
                v2::initialize(stage, &self.id)?;
                self.scan(tx, |revision, _| v2::insert(stage, &self.id, revision))
            },
            |path, expected| {
                Store::with_v2_snapshot(path, |staged| self.verify_copy(staged, expected))?;
                source.check_unchanged()
            },
        )?;
        if self.scan(copy.conn(), |_, _| Ok(()))? != observed {
            return Err(Error::Format);
        }
        self.observed.replace(observed);
        Ok(copy)
    }

    fn verify_copy(&self, staged: &Connection, expected: &Observed) -> Result<()> {
        check_database(staged)?;
        let actual = self.scan(staged, |revision, _| {
            if !revision.record().deleted {
                self.keys.state(revision)?;
            }
            Ok(())
        })?;
        if actual != *expected {
            return Err(Error::Format);
        }
        Ok(())
    }
}

fn check_database(conn: &Connection) -> Result<()> {
    // An inconsistent index could omit signed rows from an ordered scan.
    // The local profile has no way to authenticate or restore local blobs.
    if !conn.query_row("PRAGMA integrity_check(1)", [], |r| {
        Ok(r.get::<_, String>(0)? == "ok")
    })? || conn.query_row("SELECT EXISTS(SELECT 1 FROM local_blobs)", [], |r| r.get(0))?
    {
        return Err(Error::Format);
    }
    Ok(())
}

// SQLite protects the snapshot against writers. Also check that the source
// name still refers to that file before publishing the verified copy.
struct Source {
    path: PathBuf,
    file: fs::Metadata,
}

impl Source {
    fn new(path: &Path) -> Result<Self> {
        let path = Store::v2_copy_source(path)?;
        let file = path.symlink_metadata().map_err(source_error)?;
        if !file.is_file() {
            return Err(Error::Format);
        }
        Ok(Self { path, file })
    }

    fn check_unchanged(&self) -> Result<()> {
        let current = Self::new(&self.path)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            if (self.file.dev(), self.file.ino()) != (current.file.dev(), current.file.ino()) {
                return Err(Error::Format);
            }
        }
        if self.path != current.path
            || self.file.len() != current.file.len()
            || self.file.modified().map_err(source_error)?
                != current.file.modified().map_err(source_error)?
        {
            return Err(Error::Format);
        }
        Ok(())
    }
}

fn source_error(source: std::io::Error) -> Error {
    Error::Io {
        op: "check V2 copy source",
        source,
    }
}

#[cfg(test)]
mod tests;
