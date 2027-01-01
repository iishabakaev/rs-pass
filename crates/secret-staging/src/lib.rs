//! Private plaintext staging. Removal is checked, but is not secure erasure.
//!
//! The caller must stop its direct child before closing this guard. Other processes
//! of the same OS user, administrators, copied data and crash cleanup are outside
//! this guard's protection.

use std::io::{self, Write as _};
use std::path::{Path, PathBuf};

#[cfg(unix)]
mod unix;
#[cfg(unix)]
use unix as platform;
#[cfg(windows)]
#[expect(
    unsafe_code,
    reason = "Win32 creation-time security descriptors with local proofs"
)]
mod windows;
#[cfg(windows)]
use windows as platform;
#[cfg(not(any(unix, windows)))]
mod unsupported;
#[cfg(not(any(unix, windows)))]
use unsupported as platform;

#[cfg(windows)]
mod snapshot;
#[cfg(windows)]
pub use snapshot::SnapshotDirectory;

/// A fully written, closed regular file in a new private temporary directory.
pub struct TemporaryFile {
    directory: platform::Directory,
    path: PathBuf,
}

impl std::fmt::Debug for TemporaryFile {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TemporaryFile").finish_non_exhaustive()
    }
}

impl TemporaryFile {
    /// Stages exact bytes with Unix 0700/0600 permissions or a protected Windows
    /// DACL granting access only to the process's current user SID.
    ///
    /// Windows verifies the filesystem's persistent ACL support and reads back
    /// the owner and DACL of both objects before writing any plaintext.
    ///
    /// # Errors
    /// Returns an error for an unsafe filename, unsupported platform/filesystem,
    /// failed security validation, creation, write, or cleanup.
    pub fn new(name: &str, plain: &[u8]) -> io::Result<Self> {
        validate_name(name)?;
        let directory = platform::Directory::new()?;
        let path = directory.path().join(name);
        let result = (|| {
            let mut file = directory.create_file(name)?;
            file.write_all(plain)?;
            file.flush()
        })();
        if let Err(error) = result {
            directory.close()?;
            return Err(error);
        }
        Ok(Self { directory, path })
    }

    /// Path supplied to the explicitly approved native process.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Removes the directory and its contents, reporting cleanup failure.
    ///
    /// # Errors
    /// Returns an I/O error if files are locked or permissions prevent removal.
    pub fn close(self) -> io::Result<()> {
        self.directory.close()
    }
}

fn validate_name(name: &str) -> io::Result<()> {
    let base = name.split('.').next().unwrap_or_default();
    let reserved = matches!(base, "con" | "prn" | "aux" | "nul")
        || ["com", "lpt"].iter().any(|prefix| {
            base.strip_prefix(prefix)
                .is_some_and(|suffix| matches!(suffix.as_bytes(), [b'1'..=b'9']))
        });
    if name.is_empty()
        || name.len() > 128
        || !name.starts_with(|c: char| c.is_ascii_lowercase())
        || !name
            .bytes()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'.')
        || name.ends_with('.')
        || reserved
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "unsafe staging filename",
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests;
