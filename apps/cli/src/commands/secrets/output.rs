//! Serialize atomic replacement and check the version against the input under the same lock.

use std::fs::{File, TryLockError};
use std::io::Write as _;
use std::path::Path;
use std::time::Duration;

use anyhow::{Context as _, bail};
use zeroize::Zeroizing;

use super::Foreground;

struct Replacement<'a> {
    path: &'a Path,
    tmp: tempfile::NamedTempFile,
    _lock: File,
    edit: Option<&'a Foreground>,
}

pub(super) fn write_atomic(
    path: &Path,
    bytes: &[u8],
    input: Option<(&Path, &[u8])>,
    edit: Option<&Foreground>,
) -> anyhow::Result<()> {
    Replacement::prepare(path, bytes, input, edit)?.persist()
}

impl<'a> Replacement<'a> {
    fn prepare(
        path: &'a Path,
        bytes: &[u8],
        input: Option<(&Path, &[u8])>,
        edit: Option<&'a Foreground>,
    ) -> anyhow::Result<Self> {
        let dir = parent(path);
        let mut tmp = tempfile::NamedTempFile::new_in(dir).context("cannot create temp file")?;
        tmp.write_all(bytes)?;
        tmp.as_file().sync_all()?;
        let lock = writer_lock(dir, edit)?;
        if let Some((source, expected)) = input
            && same_destination(source, path)?
        {
            let current =
                Zeroizing::new(std::fs::read(path).context("cannot verify original file")?);
            if current.as_slice() != expected {
                bail!("file changed since it was read; refusing to overwrite");
            }
        }
        Ok(Self {
            path,
            tmp,
            _lock: lock,
            edit,
        })
    }

    fn persist(self) -> anyhow::Result<()> {
        if let Some(edit) = self.edit {
            edit.check()?;
        }
        self.tmp
            .persist(self.path)
            .map_err(|e| e.error)
            .with_context(|| format!("cannot write {}", self.path.display()))?;
        Ok(())
    }
}

fn parent(path: &Path) -> &Path {
    path.parent()
        .filter(|d| !d.as_os_str().is_empty())
        .unwrap_or(Path::new("."))
}

// Lock a stable object: persist replaces the destination inode.
fn writer_lock(dir: &Path, edit: Option<&Foreground>) -> anyhow::Result<File> {
    #[cfg(unix)]
    let lock = File::open(dir)?;
    #[cfg(not(unix))]
    let lock = std::fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .open(dir.join(".rs-pass-write.lock"))?;
    if let Some(edit) = edit {
        let mut waiting = false;
        loop {
            edit.check()?;
            match lock.try_lock() {
                Ok(()) => break,
                Err(TryLockError::WouldBlock) => {
                    if !waiting {
                        tracing::debug!("waiting for the secrets writer lock");
                        waiting = true;
                    }
                    std::thread::sleep(Duration::from_millis(20));
                }
                Err(TryLockError::Error(error)) => {
                    return Err(error).context("cannot lock output directory");
                }
            }
        }
    } else {
        lock.lock().context("cannot lock output directory")?;
    }
    Ok(lock)
}

fn same_destination(source: &Path, path: &Path) -> anyhow::Result<bool> {
    if path == source
        || (path.file_name() == source.file_name()
            && parent(path).canonicalize()? == parent(source).canonicalize()?)
    {
        return Ok(true);
    }
    // Renaming onto a second link would replace that directory entry alone.
    if path.try_exists()? && identity(path)? == identity(source)? {
        bail!("ambiguous output alias for the input file; use --in-place");
    }
    Ok(false)
}

#[cfg(unix)]
fn identity(path: &Path) -> std::io::Result<(u64, u64)> {
    use std::os::unix::fs::MetadataExt as _;

    let metadata = path.metadata()?;
    Ok((metadata.dev(), metadata.ino()))
}

#[cfg(windows)]
#[expect(
    unsafe_code,
    reason = "file identity fields in Windows MetadataExt are unstable"
)]
fn identity(path: &Path) -> std::io::Result<(u32, u32, u32)> {
    use std::os::windows::fs::OpenOptionsExt as _;
    use std::os::windows::io::AsRawHandle as _;
    use windows_sys::Win32::Storage::FileSystem::{
        BY_HANDLE_FILE_INFORMATION, FILE_READ_ATTRIBUTES, GetFileInformationByHandle,
    };

    let file = File::options()
        .access_mode(FILE_READ_ATTRIBUTES)
        .open(path)?;
    let mut info = BY_HANDLE_FILE_INFORMATION::default();
    // SAFETY: File owns the open handle with attribute access for this synchronous
    // query. info is a distinct, aligned writable BY_HANDLE_FILE_INFORMATION. The
    // API retains neither argument and the fields are used only on success.
    if unsafe { GetFileInformationByHandle(file.as_raw_handle(), &raw mut info) } == 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok((
        info.dwVolumeSerialNumber,
        info.nFileIndexHigh,
        info.nFileIndexLow,
    ))
}

#[cfg(all(test, unix))]
mod tests {
    use std::io::{BufRead as _, BufReader, Write as _};
    use std::process::{Command, Stdio};

    use super::{Foreground, Replacement};

    #[test]
    #[expect(
        unsafe_code,
        reason = "deliver SIGINT synchronously to the isolated writer thread"
    )]
    fn signal_at_persist_barrier_aborts_only_the_interrupted_edit() -> anyhow::Result<()> {
        const MODE: &str = "RS_PASS_TEST_PERSIST";
        const CASE: &str = "commands::secrets::output::tests::signal_at_persist_barrier_aborts_only_the_interrupted_edit";
        let path = std::path::Path::new("settings");
        // The signal disposition belongs to this one child, never the main test runner.
        if std::env::var_os(MODE).is_some() {
            let edit = Foreground::new()?;
            let prepared =
                Replacement::prepare(path, b"edited", Some((path, b"original")), Some(&edit))?;
            writeln!(std::io::stdout(), "\nprepared")?;
            let mut release = String::new();
            std::io::stdin().read_line(&mut release)?;
            if release == "interrupt\n" {
                // SAFETY: raise takes only a valid signal number. POSIX targets the
                // calling thread, with Foreground's static atomic handler still installed.
                // Unlike a process-directed kill, delivery completes before we persist.
                let raised = unsafe { nix::libc::raise(nix::libc::SIGINT) };
                assert_eq!(raised, 0);
                assert!(
                    prepared
                        .persist()
                        .unwrap_err()
                        .to_string()
                        .contains("cancelled")
                );
            } else {
                assert_eq!(release, "save\n");
                prepared.persist()?;
            }
            return Ok(());
        }
        let dir = tempfile::tempdir()?;
        for (mode, expected) in [("interrupt", &b"original"[..]), ("save", b"edited")] {
            let file = dir.path().join(path);
            std::fs::write(&file, b"original")?;
            let mut child = Command::new(std::env::current_exe()?)
                .args(["--exact", CASE, "--nocapture"])
                .current_dir(dir.path())
                .env(MODE, "1")
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .spawn()?;
            let mut output = BufReader::new(child.stdout.take().expect("stdout"));
            let mut line = String::new();
            while line != "prepared\n" {
                line.clear();
                anyhow::ensure!(output.read_line(&mut line)? > 0, "missing barrier");
            }
            writeln!(child.stdin.take().expect("stdin"), "{mode}")?;
            assert!(child.wait()?.success());
            assert_eq!(std::fs::read(file)?, expected);
            assert_eq!(std::fs::read_dir(dir.path())?.count(), 1);
        }
        Ok(())
    }
}
