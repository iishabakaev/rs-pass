//! Unix snapshot publication and nonblocking bounded regular-file reads.

use std::fs::{DirBuilder, File};
use std::io::{Read as _, Write as _};
use std::os::unix::fs::DirBuilderExt as _;
use std::path::{Path, PathBuf};

use anyhow::{Context as _, bail};
use rustix::fs::{Mode, OFlags};
use zeroize::Zeroizing;

use super::MAX_BYTES;

pub(super) fn read_regular(
    path: &Path,
    limit: usize,
    no_follow: bool,
) -> anyhow::Result<Zeroizing<Vec<u8>>> {
    let mut flags = OFlags::RDONLY | OFlags::NONBLOCK | OFlags::CLOEXEC;
    if no_follow {
        flags |= OFlags::NOFOLLOW;
    }
    let fd = rustix::fs::open(path, flags, Mode::empty()).context("agent cannot open file")?;
    let file = File::from(fd);
    if !file.metadata()?.is_file() {
        bail!("agent requires a regular file");
    }
    let mut bytes = Zeroizing::new(Vec::with_capacity(limit + 1));
    file.take(u64::try_from(limit)? + 1)
        .read_to_end(&mut bytes)
        .context("agent cannot read file")?;
    if bytes.len() > limit {
        bail!("agent file exceeds its size limit");
    }
    Ok(bytes)
}

pub(super) struct Output {
    path: PathBuf,
    name: &'static str,
    cleaned: bool,
}

impl Output {
    pub(super) fn create(path: &Path, snapshot_name: &'static str) -> anyhow::Result<Self> {
        let name = path
            .file_name()
            .context("agent output needs a directory name")?;
        let parent = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        let path = parent
            .canonicalize()
            .context("agent output parent is unavailable")?
            .join(name);
        DirBuilder::new()
            .mode(0o700)
            .create(&path)
            .context("agent output directory must be new")?;
        Ok(Self {
            path,
            name: snapshot_name,
            cleaned: false,
        })
    }

    pub(super) fn publish(&self, bytes: &[u8]) -> anyhow::Result<bool> {
        let path = self.path.join(self.name);
        match std::fs::symlink_metadata(&path) {
            Ok(_) if read_regular(&path, MAX_BYTES, true)?.as_slice() == bytes => return Ok(false),
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(_) => bail!("agent cannot inspect output"),
        }
        let mut staging =
            tempfile::NamedTempFile::new_in(&self.path).context("agent cannot stage output")?;
        staging
            .write_all(bytes)
            .context("agent cannot write output")?;
        staging
            .as_file()
            .sync_all()
            .context("agent cannot sync output")?;
        staging
            .persist(&path)
            .map_err(|_| anyhow::anyhow!("agent cannot publish output"))?;
        Ok(true)
    }

    pub(super) fn close(mut self) -> anyhow::Result<()> {
        std::fs::remove_dir_all(&self.path).context("agent output cleanup failed")?;
        self.cleaned = true;
        Ok(())
    }
}

impl Drop for Output {
    fn drop(&mut self) {
        if !self.cleaned {
            let _ = std::fs::remove_dir_all(&self.path);
        }
    }
}
