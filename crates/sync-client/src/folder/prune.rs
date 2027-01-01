//! Publish a compacted copy of the local device's log under the append lock.

use std::collections::BTreeSet;
use std::fs::{self, File, OpenOptions};
use std::io::{Read as _, Write as _};
use std::path::Path;

use rs_pass_model::DeviceId;
use rs_pass_sync_proto::{Authority, Cursor, DeviceCert, RetainedProof, compact_log};

use super::{FolderTransport, sync_dir};
use crate::{Error, Result, io};

pub(super) fn lock_log_path(path: &Path) -> Result<File> {
    let lock = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(false)
        .open(path.with_extension("log.lock"))
        .map_err(io("open log publication lock"))?;
    lock.lock().map_err(io("lock log publication"))?;
    Ok(lock)
}

impl FolderTransport {
    pub(super) fn lock_folder_publication(&self) -> Result<Option<File>> {
        #[cfg(any(target_os = "android", test))]
        if super::tree::is_document_tree(&self.root) {
            return Ok(None);
        }
        lock_log_path(&self.root.join("vault.retained")).map(Some)
    }

    pub(super) fn seed_from_proof(
        &self,
        device: DeviceId,
        auth: &dyn Authority,
        base: Cursor,
        first: &[u8],
        proof: &RetainedProof,
    ) -> Result<()> {
        let bytes = rs_pass_sync_proto::seed_log(first, auth, self.vault_id, device, base)?;
        let path = self.log_path(device);
        #[cfg(any(target_os = "android", test))]
        if super::tree::is_document_tree(&self.root) {
            let _guard = self.lock_tree()?;
            self.save_retained_checkpoint(proof)?;
            let (mut staged, token) = super::tree::with(&path, |host, path| host.stage_log(path))
                .map_err(io("stage retained log"))?;
            let result = (|| {
                let current = self.read_file(&path, "read original log")?;
                if !self.may_seed(current, device, auth, base, first)? {
                    return Ok(false);
                }
                staged.write_all(&bytes).map_err(io("write retained log"))?;
                staged.sync_all().map_err(io("sync retained log"))?;
                drop(staged);
                super::tree::with(&path, |host, path| host.publish_log(path, &token))
                    .map_err(io("publish retained log"))?;
                Ok(true)
            })();
            if !matches!(result, Ok(true)) {
                let _ = super::tree::with(&path, |host, path| host.discard_log(path, &token));
            }
            return result.map(drop);
        }
        let _guard = self.lock_folder_publication()?;
        self.save_retained_checkpoint(proof)?;
        self.access
            .write(&path, true, |path| {
                let _guard = lock_log_path(path)?;
                if self.may_seed(fs::read(path), device, auth, base, first)? {
                    publish(&path.with_extension("log.seed"), path, &bytes)?;
                }
                Ok(())
            })
            .map_err(io("coordinate retained log"))?
    }

    fn may_seed(
        &self,
        observed: std::io::Result<Vec<u8>>,
        device: DeviceId,
        auth: &dyn Authority,
        base: Cursor,
        first: &[u8],
    ) -> Result<bool> {
        let bytes = match observed {
            Ok(bytes) => bytes,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(true),
            Err(error) => return Err(io("read original log")(error)),
        };
        if bytes.strip_prefix(&rs_pass_sync_proto::log_header()) == Some(first) {
            return Ok(true);
        }
        rs_pass_sync_proto::read_log(&bytes, auth, self.vault_id, device, Some(&base))?;
        Ok(false)
    }

    pub(super) fn load_retained_checkpoint(&self) -> Result<Option<RetainedProof>> {
        let path = self.root.join("vault.retained");
        match self.read_file(&path, "read retained checkpoint")? {
            Ok(bytes) => Ok(Some(RetainedProof::from_cbor(&bytes)?)),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(error) => Err(io("read retained checkpoint")(error)),
        }
    }

    pub(super) fn prune_with_proof(
        &self,
        device: DeviceId,
        auth: &dyn Authority,
        cut: Cursor,
        expected: Cursor,
        proof: &RetainedProof,
    ) -> Result<bool> {
        #[cfg(any(target_os = "android", test))]
        if super::tree::is_document_tree(&self.root) {
            let _guard = self.lock_tree()?;
            self.check_reclamation_scope(proof)?;
            self.save_retained_checkpoint(proof)?;
            return self.prune_document_tree(device, auth, cut, expected);
        }
        let _guard = self.lock_folder_publication()?;
        self.check_reclamation_scope(proof)?;
        self.save_retained_checkpoint(proof)?;
        self.prune_own(device, auth, cut, expected)
    }

    fn check_reclamation_scope(&self, proof: &RetainedProof) -> Result<()> {
        if self
            .read_join()?
            .ok_or(Error::RetentionChanged)?
            .to_cbor()?
            != proof.join
        {
            return Err(Error::RetentionChanged);
        }
        let enrolled = proof
            .certificates
            .iter()
            .map(|bytes| DeviceCert::from_cbor(bytes).map(|cert| cert.device_id))
            .collect::<rs_pass_sync_proto::Result<BTreeSet<_>>>()?;
        if self.devices()?.iter().any(|id| !enrolled.contains(id)) {
            return Err(Error::RetentionChanged);
        }
        Ok(())
    }

    fn save_retained_checkpoint(&self, proof: &RetainedProof) -> Result<()> {
        if let Some(previous) = self.load_retained_checkpoint()? {
            proof.preserves(&previous)?;
        }
        let path = self.root.join("vault.retained");
        let bytes = proof.to_cbor()?;
        #[cfg(any(target_os = "android", test))]
        if super::tree::is_document_tree(&self.root) {
            use super::tree;
            let (mut staged, token) = tree::with(&path, |host, path| host.stage_log(path))
                .map_err(io("stage retained document"))?;
            let prepared = staged.write_all(&bytes).and_then(|()| staged.sync_all());
            drop(staged);
            let result = prepared
                .and_then(|()| tree::with(&path, |host, path| host.publish_log(path, &token)));
            if result.is_err() {
                let _ = tree::with(&path, |host, path| host.discard_log(path, &token));
            }
            return result.map_err(io("publish retained document"));
        }
        self.access
            .write(&path, true, |path| {
                if fs::read(path).is_ok_and(|existing| existing == bytes) {
                    return Ok(());
                }
                publish(&path.with_extension("retained.staging"), path, &bytes)
            })
            .map_err(io("coordinate retained checkpoint"))?
    }

    /// Reclaim an authorized prefix of the local device's log. Unsupported providers retain
    /// the original log. The caller must independently verify the full acknowledgment quorum.
    ///
    /// # Errors
    /// The log changed, its signed chain failed validation, or atomic publication failed.
    pub fn prune_own(
        &self,
        device: DeviceId,
        auth: &dyn Authority,
        cut: Cursor,
        expected: Cursor,
    ) -> Result<bool> {
        #[cfg(any(target_os = "android", test))]
        if super::tree::is_document_tree(&self.root) {
            let _guard = self.lock_tree()?;
            return self.prune_document_tree(device, auth, cut, expected);
        }
        self.access
            .write(&self.log_path(device), true, |path| {
                let _lock = lock_log_path(path)?;
                let mut log = File::open(path).map_err(io("open log for compaction"))?;
                log.lock().map_err(io("lock own log"))?;
                let mut bytes = Vec::new();
                log.read_to_end(&mut bytes)
                    .map_err(io("read log for compaction"))?;
                let Some(compacted) =
                    compact_log(&bytes, auth, self.vault_id, device, cut, expected)?
                else {
                    return Ok(false);
                };
                let staged = path.with_extension("log.compacting");
                let result = publish(&staged, path, &compacted);
                if result.is_err() {
                    let _ = fs::remove_file(&staged);
                }
                result.map(|()| true)
            })
            .map_err(io("coordinate log compaction"))?
    }

    #[cfg(any(target_os = "android", test))]
    fn prune_document_tree(
        &self,
        device: DeviceId,
        auth: &dyn Authority,
        cut: Cursor,
        expected: Cursor,
    ) -> Result<bool> {
        use super::tree;

        let path = self.log_path(device);
        let (mut staged, token) = tree::with(&path, |host, path| host.stage_log(path))
            .map_err(io("stage document tree log"))?;
        let result = (|| {
            let bytes = self
                .read_file(&path, "read log for compaction")?
                .map_err(io("read log for compaction"))?;
            let Some(compacted) = compact_log(&bytes, auth, self.vault_id, device, cut, expected)?
            else {
                return Ok(false);
            };
            staged
                .write_all(&compacted)
                .map_err(io("write compacted document tree log"))?;
            staged
                .sync_all()
                .map_err(io("sync compacted document tree log"))?;
            drop(staged);
            tree::with(&path, |host, path| host.publish_log(path, &token))
                .map_err(io("publish compacted document tree log"))?;
            Ok(true)
        })();
        if !matches!(result, Ok(true)) {
            let _ = tree::with(&path, |host, path| host.discard_log(path, &token));
        }
        result
    }
}

fn publish(staged: &Path, destination: &Path, bytes: &[u8]) -> Result<()> {
    let mut file = File::create(staged).map_err(io("stage compacted log"))?;
    file.write_all(bytes).map_err(io("write compacted log"))?;
    file.sync_all().map_err(io("sync compacted log"))?;
    drop(file);
    fs::rename(staged, destination).map_err(io("replace compacted log"))?;
    if let Some(dir) = destination.parent() {
        sync_dir(dir)?;
    }
    Ok(())
}
