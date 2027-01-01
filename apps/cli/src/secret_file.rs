//! Files holding secrets (Emergency Kit, exports): never overwritten, mode 0600.

use std::fs::{File, OpenOptions};
use std::io::{self, Write as _};
use std::path::Path;

use anyhow::Context as _;

pub(crate) fn create(path: &Path, bytes: &[u8]) -> anyhow::Result<()> {
    let mut file = open(path)?;
    file.write_all(bytes)
        .with_context(|| format!("cannot write {}", path.display()))?;
    Ok(())
}

/// Publish only a complete, synced file. Never replace a concurrent creator's file.
pub(crate) fn publish_new(
    path: &Path,
    write: impl FnOnce(&mut File) -> io::Result<()>,
    sync: impl FnOnce(&File) -> io::Result<()>,
) -> anyhow::Result<()> {
    let parent = path
        .parent()
        .filter(|dir| !dir.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let mut file = tempfile::NamedTempFile::new_in(parent)
        .with_context(|| format!("cannot create {}", path.display()))?;
    write(file.as_file_mut())
        .and_then(|()| sync(file.as_file()))
        .with_context(|| format!("cannot write {}", path.display()))?;
    file.persist_noclobber(path)
        .map_err(|error| error.error)
        .with_context(|| format!("cannot create {}", path.display()))?;
    Ok(())
}

pub(crate) fn open(path: &Path) -> anyhow::Result<File> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    options
        .open(path)
        .with_context(|| format!("cannot create {}", path.display()))
}
