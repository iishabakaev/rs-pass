//! Atomic Windows snapshots inside a creation-time private directory.

use std::io::{self, Read as _, Write as _};
use std::path::Path;

use zeroize::Zeroizing;

use crate::windows::Directory;

const MAX_BYTES: usize = 16 * 1024 * 1024;

/// A new private Windows output directory with one atomically replaced snapshot.
///
/// The protected DACL grants access only to the current process user SID. The
/// directory remains held against rename until cleanup. Administrators, other
/// processes of the same user, copied data and crash cleanup are outside this
/// guard's protection. Readers must allow delete sharing for replacement.
pub struct SnapshotDirectory {
    directory: Directory,
    name: String,
}

impl std::fmt::Debug for SnapshotDirectory {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SnapshotDirectory").finish_non_exhaustive()
    }
}

impl SnapshotDirectory {
    /// Creates a new output directory under an existing parent.
    ///
    /// Existing directories, files and reparse points are never adopted. The
    /// filesystem must support persistent ACLs; owner and protected current-user
    /// DACL are verified before the guard is returned.
    ///
    /// # Errors
    /// Returns an error for invalid names, an existing output path, unavailable
    /// parent, unsupported filesystem or failed creation/security validation.
    pub fn create(path: &Path, name: &str) -> io::Result<Self> {
        crate::validate_name(name)?;
        Ok(Self {
            directory: Directory::create(path)?,
            name: name.to_owned(),
        })
    }

    /// Publishes exact bytes after a full write, sync and close of a private file.
    ///
    /// Returns false without rewriting when the current snapshot is identical.
    /// Every existing snapshot must be regular, non-reparse and keep the exact
    /// protected current-user DACL. Comparisons use a bounded zeroizing buffer.
    ///
    /// # Errors
    /// Returns an error for snapshots above 16 MiB, invalid existing output,
    /// failed security validation, write/sync/rename or staging-file cleanup.
    pub fn publish(&self, bytes: &[u8]) -> io::Result<bool> {
        if bytes.len() > MAX_BYTES {
            return Err(io::ErrorKind::FileTooLarge.into());
        }
        if self.unchanged(bytes)? {
            return Ok(false);
        }
        let name = format!("stage.{}", uuid::Uuid::new_v4().simple());
        let path = self.directory.path().join(&name);
        let result = (|| {
            let mut file = self.directory.create_file(&name)?;
            file.write_all(bytes)?;
            file.sync_all()?;
            drop(file);
            std::fs::rename(&path, self.directory.path().join(&self.name))
        })();
        if let Err(error) = result {
            match std::fs::remove_file(&path) {
                Ok(()) => {}
                Err(cleanup) if cleanup.kind() == io::ErrorKind::NotFound => {}
                Err(cleanup) => return Err(cleanup),
            }
            return Err(error);
        }
        Ok(true)
    }

    fn unchanged(&self, bytes: &[u8]) -> io::Result<bool> {
        let file = match self.directory.read_file(&self.name) {
            Ok(file) => file,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(false),
            Err(error) => return Err(error),
        };
        let mut previous = Zeroizing::new(Vec::with_capacity(MAX_BYTES + 1));
        file.take((MAX_BYTES + 1) as u64)
            .read_to_end(&mut previous)?;
        if previous.len() > MAX_BYTES {
            return Err(io::ErrorKind::FileTooLarge.into());
        }
        Ok(previous.as_slice() == bytes)
    }

    /// Removes the whole output directory, reporting locked files and failures.
    ///
    /// # Errors
    /// Returns an I/O error if permissions or open handles prevent removal.
    pub fn close(self) -> io::Result<()> {
        self.directory.close()
    }
}
