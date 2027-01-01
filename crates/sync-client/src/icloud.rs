//! iCloud Drive: the app's ubiquity container and coordinated file access on Apple platforms
//! for folders a file provider manages (`docs/tech/sync.md` § iCloud Drive). Other folders and
//! other platforms: plain `std::fs`, no container.

use std::io;
use std::path::{Path, PathBuf};

/// iCloud container of the iOS and macOS app (entitlements, `NSUbiquitousContainers`).
pub const CONTAINER: &str = "iCloud.dev.rs-pass";

/// Whether this platform has iCloud Drive.
pub const SUPPORTED: bool = cfg!(target_vendor = "apple");

/// The container's `Documents` folder, shown as "rs-pass" in iCloud Drive (Files, Finder).
/// `None`: not an Apple platform, iCloud Drive off or signed out, or (macOS without the
/// entitlement, an unsigned build) no entitled device used the container yet. Blocks: not on the main thread.
#[must_use]
pub fn folder() -> Option<PathBuf> {
    imp::container().map(|c| c.join("Documents"))
}

/// How a shared folder's files are read and written: through `NSFileCoordinator` where a file
/// provider manages the folder, else directly.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Access {
    coordinated: bool,
}

impl Access {
    /// Coordinated on Apple platforms if `folder` (symlinks resolved) is in iCloud Drive or a
    /// File Provider folder.
    pub(crate) fn for_folder(folder: &Path) -> Self {
        let folder = std::fs::canonicalize(folder).unwrap_or_else(|_| folder.to_owned());
        Self {
            coordinated: SUPPORTED && provider_managed(&folder),
        }
    }

    /// Outer error: the coordination failed; inner: the read (callers handle `NotFound`).
    pub(crate) fn read(self, path: &Path) -> io::Result<io::Result<Vec<u8>>> {
        self.read_limited(path, None)
    }

    pub(crate) fn read_limited(
        self,
        path: &Path,
        limit: Option<u64>,
    ) -> io::Result<io::Result<Vec<u8>>> {
        if self.coordinated {
            imp::read(path, limit)
        } else {
            Ok(read_file(path, limit))
        }
    }

    /// Write through `f` (`replacing`: the file is swapped as a whole). Outer error: the
    /// coordination failed.
    pub(crate) fn write<T>(
        self,
        path: &Path,
        replacing: bool,
        f: impl FnOnce(&Path) -> T,
    ) -> io::Result<T> {
        if self.coordinated {
            imp::write(path, replacing, f)
        } else {
            Ok(f(path))
        }
    }
}

fn read_file(path: &Path, limit: Option<u64>) -> io::Result<Vec<u8>> {
    use std::io::Read as _;
    if let Some(limit) = limit {
        let mut bytes = Vec::new();
        std::fs::File::open(path)?
            .take(limit)
            .read_to_end(&mut bytes)?;
        Ok(bytes)
    } else {
        std::fs::read(path)
    }
}

/// iCloud Drive and ubiquity containers (`…/Library/Mobile Documents`, on iOS under
/// `/private/var/mobile`) and macOS File Provider folders (`~/Library/CloudStorage`: Dropbox,
/// `OneDrive`, Google Drive). The first coordinated access of a process costs a scan of the
/// executable's directory, so plain folders (Syncthing, local) skip coordination.
fn provider_managed(path: &Path) -> bool {
    let parts = path.components().map(std::path::Component::as_os_str);
    parts.clone().zip(parts.skip(1)).any(|(library, provider)| {
        library == "Library" && (provider == "Mobile Documents" || provider == "CloudStorage")
    })
}

/// iOS: before the first access to a stored iCloud folder after launch, resolve the container
/// once; that opens the app sandbox to it.
pub(crate) fn prepare(folder: &std::path::Path) {
    #[cfg(target_os = "ios")]
    {
        static ONCE: std::sync::Once = std::sync::Once::new();
        let ubiquitous = folder
            .components()
            .any(|c| c.as_os_str() == "Mobile Documents");
        if ubiquitous {
            ONCE.call_once(|| drop(imp::container()));
        }
    }
    #[cfg(not(target_os = "ios"))]
    let _ = folder;
}

#[cfg(not(target_vendor = "apple"))]
mod imp {
    use std::io;
    use std::path::{Path, PathBuf};

    pub(super) fn container() -> Option<PathBuf> {
        None
    }

    /// Not reached: [`super::Access`] coordinates only where [`super::SUPPORTED`].
    #[expect(
        clippy::unnecessary_wraps,
        reason = "same signature as the coordinated read"
    )]
    pub(super) fn read(path: &Path, limit: Option<u64>) -> io::Result<io::Result<Vec<u8>>> {
        Ok(super::read_file(path, limit))
    }

    #[expect(
        clippy::unnecessary_wraps,
        reason = "same signature as the coordinated write"
    )]
    pub(super) fn write<T>(
        path: &Path,
        _replacing: bool,
        f: impl FnOnce(&Path) -> T,
    ) -> io::Result<T> {
        Ok(f(path))
    }
}

#[cfg(target_vendor = "apple")]
#[expect(
    unsafe_code,
    reason = "the NSURL a file coordinator passes to its accessor block"
)]
mod imp {
    use std::cell::{Cell, RefCell};
    use std::io;
    use std::path::{Path, PathBuf};
    use std::ptr::NonNull;

    use block2::RcBlock;
    use objc2::rc::Retained;
    use objc2_foundation::{
        NSError, NSFileCoordinator, NSFileCoordinatorReadingOptions,
        NSFileCoordinatorWritingOptions, NSFileManager, NSString, NSURL,
    };

    /// Through the entitlement (iOS, signed macOS builds); on iOS that also opens the app sandbox
    /// to the container. Unsigned macOS builds: the container's folder under
    /// `~/Library/Mobile Documents`, there once an entitled device used it.
    pub(super) fn container() -> Option<PathBuf> {
        let id = NSString::from_str(super::CONTAINER);
        if let Some(url) =
            NSFileManager::defaultManager().URLForUbiquityContainerIdentifier(Some(&id))
        {
            return url.to_file_path();
        }
        #[cfg(target_os = "macos")]
        {
            let home = std::env::var_os("HOME")?;
            let dir = Path::new(&home)
                .join("Library/Mobile Documents")
                .join(super::CONTAINER.replace('.', "~"));
            if dir.is_dir() {
                return Some(dir);
            }
        }
        None
    }

    /// Coordinated read: an evicted iCloud file is downloaded before it is read. Outer error:
    /// the coordination failed; inner: the read.
    pub(super) fn read(path: &Path, limit: Option<u64>) -> io::Result<io::Result<Vec<u8>>> {
        let out = RefCell::new(None);
        let accessor = RcBlock::new(|url: NonNull<NSURL>| {
            // SAFETY: the coordinator passes a valid NSURL, alive for the accessor call.
            let url = unsafe { url.as_ref() };
            *out.borrow_mut() = Some(url.to_file_path().map_or_else(
                || Err(io::Error::other("coordinated URL is not a file path")),
                |path| super::read_file(&path, limit),
            ));
        });
        coordinate(path, |coordinator, url, error| {
            coordinator.coordinateReadingItemAtURL_options_error_byAccessor(
                url,
                NSFileCoordinatorReadingOptions::empty(),
                Some(error),
                &accessor,
            );
        })?;
        Ok(out
            .take()
            .unwrap_or_else(|| Err(io::Error::other("coordinated read did not run"))))
    }

    /// Coordinated write through `f` (`replacing`: the file is swapped as a whole). Outer error:
    /// the coordination failed.
    pub(super) fn write<T>(
        path: &Path,
        replacing: bool,
        f: impl FnOnce(&Path) -> T,
    ) -> io::Result<T> {
        let f = Cell::new(Some(f));
        let out = RefCell::new(None);
        let accessor = RcBlock::new(|url: NonNull<NSURL>| {
            // SAFETY: the coordinator passes a valid NSURL, alive for the accessor call.
            let url = unsafe { url.as_ref() };
            if let (Some(f), Some(path)) = (f.take(), url.to_file_path()) {
                *out.borrow_mut() = Some(f(&path));
            }
        });
        let options = if replacing {
            NSFileCoordinatorWritingOptions::ForReplacing
        } else {
            NSFileCoordinatorWritingOptions::empty()
        };
        coordinate(path, |coordinator, url, error| {
            coordinator.coordinateWritingItemAtURL_options_error_byAccessor(
                url,
                options,
                Some(error),
                &accessor,
            );
        })?;
        out.take()
            .ok_or_else(|| io::Error::other("coordinated write did not run"))
    }

    fn coordinate(
        path: &Path,
        call: impl FnOnce(&NSFileCoordinator, &NSURL, &mut Option<Retained<NSError>>),
    ) -> io::Result<()> {
        let url = NSURL::from_file_path(path)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "not a file path"))?;
        let coordinator = NSFileCoordinator::new();
        let mut error = None;
        call(&coordinator, &url, &mut error);
        match error {
            Some(e) => Err(io::Error::other(e.localizedDescription().to_string())),
            None => Ok(()),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::io::ErrorKind;
    use std::path::Path;

    use super::{Access, SUPPORTED, provider_managed};

    #[test]
    fn only_file_provider_folders_are_coordinated() {
        for managed in [
            "/Users/a/Library/Mobile Documents/iCloud~dev~rs-pass/Documents",
            "/Users/a/Library/Mobile Documents/com~apple~CloudDocs/Vaults",
            "/private/var/mobile/Library/Mobile Documents/iCloud~dev~rs-pass/Documents",
            "/Users/a/Library/CloudStorage/Dropbox/rs-pass",
        ] {
            assert!(provider_managed(Path::new(managed)), "{managed}");
        }
        for plain in [
            "/Users/a/Sync/rs-pass",
            "/Users/a/Library/Application Support/rs-pass",
            "/tmp/Mobile Documents/CloudStorage",
        ] {
            assert!(!provider_managed(Path::new(plain)), "{plain}");
        }
    }

    /// The coordinated branch (Apple; elsewhere the plain one) reads back what it wrote.
    #[test]
    fn coordinated_access_reads_back_its_writes() -> std::io::Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("log");
        let access = Access {
            coordinated: SUPPORTED,
        };
        access.write(&path, false, |p| std::fs::write(p, b"one"))??;
        access.write(&path, true, |p| std::fs::write(p, b"two"))??;
        assert_eq!(access.read(&path)??, b"two");
        let missing = access.read(&dir.path().join("missing"))?;
        assert_eq!(missing.map_err(|e| e.kind()), Err(ErrorKind::NotFound));
        Ok(())
    }
}
