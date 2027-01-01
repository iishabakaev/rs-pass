//! Windows snapshots reuse creation-time private ACL staging.

use std::io::Read as _;
use std::path::Path;

use anyhow::{Context as _, bail};
use rs_pass_secret_staging::SnapshotDirectory;
use zeroize::Zeroizing;

pub(super) struct Output(SnapshotDirectory);

impl Output {
    pub(super) fn create(path: &Path, name: &'static str) -> anyhow::Result<Self> {
        SnapshotDirectory::create(path, name)
            .map(Self)
            .map_err(|_| anyhow::anyhow!("agent cannot create private output directory"))
    }

    pub(super) fn publish(&self, bytes: &[u8]) -> anyhow::Result<bool> {
        self.0
            .publish(bytes)
            .map_err(|_| anyhow::anyhow!("agent cannot publish private output"))
    }

    pub(super) fn close(self) -> anyhow::Result<()> {
        self.0
            .close()
            .map_err(|_| anyhow::anyhow!("agent output cleanup failed"))
    }
}

pub(super) fn read_regular(path: &Path, limit: usize) -> anyhow::Result<Zeroizing<Vec<u8>>> {
    // Credential mounts may use regular-file symlinks; reject known special inputs
    // before opening, then validate the opened file rather than trusting the path.
    if !std::fs::metadata(path)
        .context("agent cannot inspect file")?
        .is_file()
    {
        bail!("agent requires a regular file");
    }
    let file = std::fs::File::open(path).context("agent cannot open file")?;
    if !file.metadata()?.is_file() {
        bail!("agent requires a regular file");
    }
    let capacity = limit
        .checked_add(1)
        .context("agent file limit is invalid")?;
    let mut bytes = Zeroizing::new(Vec::with_capacity(capacity));
    file.take(u64::try_from(capacity)?)
        .read_to_end(&mut bytes)
        .context("agent cannot read file")?;
    if bytes.len() > limit {
        bail!("agent file exceeds its size limit");
    }
    Ok(bytes)
}
