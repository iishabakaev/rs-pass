//! Android document-tree I/O. URIs stay inside the native shell and vault metadata.

use std::fs::File;
use std::io;
use std::path::Path;
use std::sync::{Mutex, OnceLock};

/// OS operations on a granted tree and its logical descendants. The host resolves each
/// descendant through the provider's document IDs.
pub trait DocumentTree: Send + Sync {
    /// # Errors
    /// The provider cannot read the display name.
    fn name(&self, path: &str) -> io::Result<String>;
    /// # Errors
    /// The provider cannot list the directory.
    fn directories(&self, path: &str) -> io::Result<Vec<String>>;
    /// # Errors
    /// The provider cannot list the directory.
    fn files(&self, path: &str) -> io::Result<Vec<String>>;
    /// # Errors
    /// The provider cannot find or create a parent directory.
    fn create_directories(&self, path: &str) -> io::Result<()>;
    /// # Errors
    /// The file does not exist or cannot be read.
    fn open_read(&self, path: &str) -> io::Result<File>;
    /// # Errors
    /// The provider cannot open or create a seekable own log.
    fn open_log(&self, path: &str) -> io::Result<File>;
    /// # Errors
    /// The provider cannot create a staging document or read the previous join.
    fn stage_join(&self, path: &str) -> io::Result<(File, String)>;
    /// # Errors
    /// The staging document is missing, the previous join changed, or publication failed.
    fn publish_join(&self, path: &str, token: &str) -> io::Result<()>;
    /// # Errors
    /// The provider could not remove this attempt's unpublished staging document.
    fn discard_join(&self, path: &str, token: &str) -> io::Result<()>;

    /// Create a staging file pinned to this exact version of the original log.
    ///
    /// # Errors
    /// Atomic replacement is unavailable or the current file cannot be read.
    fn stage_log(&self, _: &str) -> io::Result<(File, String)> {
        Err(io::ErrorKind::Unsupported.into())
    }

    /// Publish a complete, durable replacement if the previous log has not changed.
    ///
    /// # Errors
    /// The previous file changed or publication is unavailable.
    fn publish_log(&self, _: &str, _: &str) -> io::Result<()> {
        Err(io::ErrorKind::Unsupported.into())
    }

    /// Delete this attempt's unpublished staging file.
    ///
    /// # Errors
    /// The provider rejected cleanup.
    fn discard_log(&self, _: &str, _: &str) -> io::Result<()> {
        Err(io::ErrorKind::Unsupported.into())
    }
}

static HOST: OnceLock<Box<dyn DocumentTree>> = OnceLock::new();
pub(crate) static WRITE: Mutex<()> = Mutex::new(());

/// Install the app's document provider bridge once, before opening any vault.
pub fn register(host: impl DocumentTree + 'static) {
    let _ = HOST.set(Box::new(host));
}

#[must_use]
pub fn is_document_tree(path: &Path) -> bool {
    path.to_str().is_some_and(|p| p.starts_with("content://"))
}

pub(crate) fn with<T>(
    path: &Path,
    call: impl FnOnce(&dyn DocumentTree, &str) -> io::Result<T>,
) -> io::Result<T> {
    let path = path.to_str().ok_or(io::ErrorKind::InvalidInput)?;
    let host = HOST.get().ok_or(io::ErrorKind::Unsupported)?;
    call(host.as_ref(), path)
}

/// Provider display name of the selected folder.
///
/// # Errors
/// The provider is unavailable or access was lost.
pub fn name(path: &Path) -> io::Result<String> {
    with(path, |host, path| host.name(path))
}

pub(crate) fn is_granted_root(path: &Path) -> bool {
    let Some((_, document)) = path.to_str().and_then(|s| s.split_once("/tree/")) else {
        return false;
    };
    !document.contains('/')
}
