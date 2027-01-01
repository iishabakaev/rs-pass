//! `<folder>/<vault_id>/{vault.join, devices/<device_id>.log}`. Reads and writes are
//! coordinated on Apple platforms where a file provider manages the folder ([`crate::icloud`]).

use std::fs::{self, File, OpenOptions};
use std::io::{ErrorKind, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use rs_pass_model::{DeviceId, VaultId};
use rs_pass_sync_proto::Authority;
use rs_pass_sync_proto::{Cursor, JoinInfo, LogRead, log_header, read_log};

#[cfg(any(target_os = "android", test))]
use crate::document_tree as tree;
use crate::{Error, Result, Transport, folder_log, icloud, io};

mod activity;
mod prune;

const JOIN: &str = "vault.join";
const DEVICES: &str = "devices";
const LOG_EXT: &str = "log";

/// One vault's directory inside a shared folder.
#[derive(Debug, Clone)]
pub struct FolderTransport {
    root: PathBuf,
    vault_id: VaultId,
    access: icloud::Access,
}

impl FolderTransport {
    /// Use (and create if missing) `<folder>/<vault_id>/devices`.
    ///
    /// # Errors
    /// [`Error::Io`] if the directories cannot be created.
    pub fn open(folder: &Path, vault_id: VaultId) -> Result<Self> {
        folder_log::run("open", || {
            let root = Self::vault_directory(folder, vault_id)?;
            #[cfg(any(target_os = "android", test))]
            if tree::is_document_tree(&root) {
                let _write = tree::WRITE.lock().map_err(|_| {
                    io("lock document tree")(std::io::Error::other("lock poisoned"))
                })?;
                tree::with(&root.join(DEVICES), |host, path| {
                    host.create_directories(path)
                })
                .map_err(io("create vault folder"))?;
                return Ok(Self {
                    access: icloud::Access::for_folder(&root),
                    root,
                    vault_id,
                });
            }
            icloud::prepare(folder);
            fs::create_dir_all(root.join(DEVICES)).map_err(io("create vault folder"))?;
            Ok(Self {
                access: icloud::Access::for_folder(&root),
                root,
                vault_id,
            })
        })
    }

    /// Vault directories in a shared folder (names that parse as vault ids).
    ///
    /// # Errors
    /// [`Error::Io`] if `folder` cannot be listed.
    pub fn vaults(folder: &Path) -> Result<Vec<VaultId>> {
        folder_log::run("vaults", || {
            #[cfg(any(target_os = "android", test))]
            if tree::is_document_tree(folder) {
                let mut out: Vec<VaultId> = tree::with(folder, |host, path| host.directories(path))
                    .map_err(io("list shared folder"))?
                    .iter()
                    .filter_map(|name| name.parse().ok())
                    .collect();
                out.sort_unstable();
                out.dedup();
                return Ok(out);
            }
            let mut out: Vec<VaultId> = fs::read_dir(folder)
                .map_err(io("list shared folder"))?
                .filter_map(|e| e.ok()?.file_name().to_str()?.parse().ok())
                .collect();
            out.sort();
            Ok(out)
        })
    }

    /// Resolve a selected vault directory to its transport root and id.
    ///
    /// # Errors
    /// The Android document provider could not be read.
    pub fn selected_vault(folder: &Path) -> Result<Option<(PathBuf, VaultId)>> {
        #[cfg(any(target_os = "android", test))]
        if tree::is_document_tree(folder) {
            let granted_root = tree::is_granted_root(folder);
            let name = if granted_root {
                Some(tree::name(folder).map_err(io("read folder name"))?)
            } else {
                folder
                    .file_name()
                    .and_then(|n| n.to_str())
                    .map(str::to_owned)
            };
            if let Some(id) = name.and_then(|name| name.parse::<VaultId>().ok()) {
                let joined = tree::with(&folder.join(JOIN), |host, path| host.open_read(path));
                return match joined {
                    Ok(_) => Ok(Some((
                        if granted_root {
                            folder
                        } else {
                            folder.parent().unwrap_or(folder)
                        }
                        .to_path_buf(),
                        id,
                    ))),
                    Err(e) if e.kind() == ErrorKind::NotFound => Ok(None),
                    Err(e) => Err(io("read vault.join")(e)),
                };
            }
            return Ok(None);
        }
        let id = folder
            .file_name()
            .and_then(|n| n.to_str())
            .and_then(|n| n.parse().ok());
        Ok(id
            .zip(folder.parent())
            .filter(|_| folder.join(JOIN).exists())
            .map(|(id, parent)| (parent.to_path_buf(), id)))
    }

    /// Path of a vault under a transport root. An Android grant can itself be the vault directory.
    ///
    /// # Errors
    /// The Android document provider could not be read.
    pub fn vault_directory(folder: &Path, vault_id: VaultId) -> Result<PathBuf> {
        let name = vault_id.to_string();
        #[cfg(any(target_os = "android", test))]
        if tree::is_document_tree(folder)
            && tree::is_granted_root(folder)
            && tree::name(folder).map_err(io("read folder name"))? == name
        {
            return Ok(folder.to_path_buf());
        }
        Ok(folder.join(name))
    }

    #[must_use]
    pub fn root(&self) -> &Path {
        &self.root
    }

    pub(crate) fn devices_dir(&self) -> PathBuf {
        self.root.join(DEVICES)
    }

    fn log_path(&self, device: DeviceId) -> PathBuf {
        self.devices_dir().join(format!("{device}.{LOG_EXT}"))
    }

    /// Write `vault.join` once (temp file + fsync + rename). Same content again is a no-op.
    ///
    /// # Errors
    /// [`Error::JoinExists`] if a different join file exists; I/O errors.
    pub fn write_join(&self, join: &JoinInfo) -> Result<()> {
        folder_log::run("write_join", || {
            #[cfg(any(target_os = "android", test))]
            let _write = self.lock_tree()?;
            let _publication = self.lock_folder_publication()?;
            let bytes = join.to_cbor()?;
            match self.read_file(&self.root.join(JOIN), "read vault.join")? {
                Ok(existing) if existing == bytes => return Ok(()),
                Ok(_) => return Err(Error::JoinExists),
                Err(e) if e.kind() == ErrorKind::NotFound => {}
                Err(e) => return Err(io("read vault.join")(e)),
            }
            self.put_join(&bytes)
        })
    }

    /// Replace `vault.join` (revocations, key epochs). Callers verify the existing file belongs
    /// to the same user before replacing it.
    ///
    /// # Errors
    /// I/O errors.
    pub fn replace_join(&self, join: &JoinInfo) -> Result<()> {
        folder_log::run("replace_join", || {
            #[cfg(any(target_os = "android", test))]
            let _write = self.lock_tree()?;
            let _publication = self.lock_folder_publication()?;
            self.put_join(&join.to_cbor()?)
        })
    }

    #[cfg(any(target_os = "android", test))]
    fn lock_tree(&self) -> Result<Option<std::sync::MutexGuard<'static, ()>>> {
        tree::is_document_tree(&self.root)
            .then(|| {
                tree::WRITE
                    .lock()
                    .map_err(|_| io("lock document tree")(std::io::Error::other("lock poisoned")))
            })
            .transpose()
    }

    fn put_join(&self, bytes: &[u8]) -> Result<()> {
        #[cfg(any(target_os = "android", test))]
        if tree::is_document_tree(&self.root) {
            return tree::with(&self.root, |host, path| {
                let (mut staged, token) = host.stage_join(path)?;
                let written = staged.write_all(bytes).and_then(|()| staged.sync_all());
                drop(staged);
                let published = written.and_then(|()| host.publish_join(path, &token));
                if published.is_err() {
                    let _ = host.discard_join(path, &token);
                }
                published
            })
            .map_err(io("publish vault.join"));
        }
        self.access
            .write(&self.root.join(JOIN), true, |path| {
                let tmp = self.root.join(format!(".{JOIN}.tmp"));
                let mut file = File::create(&tmp).map_err(io("create vault.join"))?;
                file.write_all(bytes).map_err(io("write vault.join"))?;
                file.sync_all().map_err(io("sync vault.join"))?;
                fs::rename(&tmp, path).map_err(io("rename vault.join"))?;
                sync_dir(&self.root)
            })
            .map_err(io("coordinate vault.join"))?
    }

    /// `None` until the creating device's folder has synced here.
    ///
    /// # Errors
    /// I/O or decode errors.
    pub fn read_join(&self) -> Result<Option<JoinInfo>> {
        folder_log::run("read_join", || {
            match self.read_file(&self.root.join(JOIN), "read vault.join")? {
                Ok(bytes) => Ok(Some(JoinInfo::from_cbor(&bytes)?)),
                Err(e) if e.kind() == ErrorKind::NotFound => Ok(None),
                Err(e) => Err(io("read vault.join")(e)),
            }
        })
    }

    /// Devices with a log file. Foreign files (sync-tool conflict copies, temp files) are ignored.
    /// An iCloud placeholder (`.<device>.log.icloud`, not downloaded yet) counts: reading the log
    /// downloads it.
    ///
    /// # Errors
    /// [`Error::Io`] if the directory cannot be listed.
    pub fn devices(&self) -> Result<Vec<DeviceId>> {
        folder_log::run("devices", || {
            #[cfg(any(target_os = "android", test))]
            if tree::is_document_tree(&self.root) {
                let mut out: Vec<DeviceId> =
                    tree::with(&self.devices_dir(), |host, path| host.files(path))
                        .map_err(io("list devices"))?
                        .iter()
                        .filter_map(|name| name.strip_suffix(".log")?.parse().ok())
                        .collect();
                out.sort_unstable();
                out.dedup();
                return Ok(out);
            }
            let mut out = Vec::new();
            for entry in fs::read_dir(self.devices_dir()).map_err(io("list devices"))? {
                let name = entry.map_err(io("list devices"))?.file_name();
                let parsed = name
                    .to_str()
                    .map(|n| {
                        n.strip_prefix('.')
                            .and_then(|n| n.strip_suffix(".icloud"))
                            .unwrap_or(n)
                    })
                    .and_then(|n| n.strip_suffix(".log"))
                    .and_then(|stem| stem.parse::<DeviceId>().ok());
                out.extend(parsed);
            }
            out.sort();
            out.dedup();
            Ok(out)
        })
    }

    /// Append frames (from [`rs_pass_sync_proto::append_frame`], built on `expected`) to this
    /// device's log. Serializes writers, drops a torn tail left by a crash, refuses if the
    /// log is not at `expected`, fsyncs before returning.
    ///
    /// # Errors
    /// [`Error::Diverged`] if the log on disk is not at `expected`; verification or I/O errors.
    pub fn push(
        &self,
        device: DeviceId,
        auth: &dyn Authority,
        expected: &Cursor,
        frames: &[Vec<u8>],
    ) -> Result<()> {
        folder_log::run("push", || {
            #[cfg(any(target_os = "android", test))]
            if tree::is_document_tree(&self.root) {
                let _write = self.lock_tree()?;
                let mut file = tree::with(&self.log_path(device), |host, path| host.open_log(path))
                    .map_err(io("open own log"))?;
                return self
                    .append_file(&mut file, device, auth, expected, frames)
                    .map(drop);
            }
            let _publication = (*expected == Cursor::START)
                .then(|| self.lock_folder_publication())
                .transpose()?;
            self.access
                .write(&self.log_path(device), false, |path| {
                    self.append(path, device, auth, expected, frames)
                })
                .map_err(io("coordinate own log"))?
        })
    }

    fn append(
        &self,
        path: &Path,
        device: DeviceId,
        auth: &dyn Authority,
        expected: &Cursor,
        frames: &[Vec<u8>],
    ) -> Result<()> {
        let _guard = prune::lock_log_path(path)?;
        let mut file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(path)
            .map_err(io("open own log"))?;
        file.lock().map_err(io("lock own log"))?;
        if self.append_file(&mut file, device, auth, expected, frames)? {
            sync_dir(&self.devices_dir())?;
        }
        Ok(())
    }

    fn append_file(
        &self,
        file: &mut File,
        device: DeviceId,
        auth: &dyn Authority,
        expected: &Cursor,
        frames: &[Vec<u8>],
    ) -> Result<bool> {
        let mut bytes = Vec::new();
        file.read_to_end(&mut bytes).map_err(io("read own log"))?;
        // New file, or a crash while writing the header.
        let created = bytes.len() < log_header().len() && log_header().starts_with(&bytes);
        if created {
            bytes = log_header().to_vec();
        }
        self.check_own(&bytes, auth, device, expected)?;
        // Created: write the header at 0. Otherwise cut a torn tail left by a crash.
        let keep = if created {
            0
        } else {
            rs_pass_sync_proto::complete_log_len(&bytes)?
        };
        file.set_len(keep as u64)
            .map_err(io("truncate torn tail"))?;
        file.seek(SeekFrom::Start(keep as u64))
            .map_err(io("seek own log"))?;
        if created {
            file.write_all(&log_header())
                .map_err(io("write log header"))?;
        }
        for frame in frames {
            file.write_all(frame).map_err(io("append frame"))?;
        }
        file.sync_all().map_err(io("sync own log"))?;
        Ok(created)
    }

    fn check_own(
        &self,
        bytes: &[u8],
        auth: &dyn Authority,
        device: DeviceId,
        expected: &Cursor,
    ) -> Result<()> {
        let known = (expected.seq > 0).then_some(expected);
        let mut read = read_log(bytes, auth, self.vault_id, device, known)?;
        if read.incomplete_tail && known.is_some() {
            // Writers are serialized. A torn frame cannot replace an acknowledged
            // frame, even though readers tolerate a temporarily short file.
            let complete = bytes
                .get(..rs_pass_sync_proto::complete_log_len(bytes)?)
                .ok_or(rs_pass_sync_proto::Error::Rollback)?;
            read = read_log(complete, auth, self.vault_id, device, known)?;
        }
        if read.cursor.seq != expected.seq {
            return Err(Error::Diverged {
                on_disk: read.cursor.seq,
                expected: expected.seq,
            });
        }
        Ok(())
    }

    /// Read one device's log after `known` (own log: recovery after a crash between push and
    /// saving the cursor).
    ///
    /// # Errors
    /// I/O or verification errors.
    pub fn read(
        &self,
        device: DeviceId,
        auth: &dyn Authority,
        known: Option<&Cursor>,
    ) -> Result<LogRead> {
        folder_log::run("read", || {
            let bytes = self
                .read_file(&self.log_path(device), "read device log")?
                .map_err(io("read device log"))?;
            Ok(read_log(&bytes, auth, self.vault_id, device, known)?)
        })
    }

    /// The inner result is the read itself (callers handle `NotFound`).
    fn read_file(&self, path: &Path, op: &'static str) -> Result<std::io::Result<Vec<u8>>> {
        #[cfg(any(target_os = "android", test))]
        if tree::is_document_tree(path) {
            return Ok(tree::with(path, |host, path| {
                let mut bytes = Vec::new();
                host.open_read(path)?.read_to_end(&mut bytes)?;
                Ok(bytes)
            }));
        }
        self.access.read(path).map_err(io(op))
    }
}

impl Transport for FolderTransport {
    fn read_activity(
        &self,
        device: DeviceId,
        _: &rs_pass_sync_proto::membership::Roster,
    ) -> Result<Option<Vec<u8>>> {
        self.activity_read(device)
    }

    fn publish_activity(
        &self,
        device: DeviceId,
        roster: &rs_pass_sync_proto::membership::Roster,
        bytes: &[u8],
    ) -> Result<i64> {
        self.activity_publish(device, roster, bytes)
    }

    fn prune_own(
        &self,
        device: DeviceId,
        auth: &dyn Authority,
        _: rs_pass_sync_proto::CheckpointRef,
        cut: Cursor,
        expected: Cursor,
        proof: &rs_pass_sync_proto::RetainedProof,
    ) -> Result<bool> {
        self.prune_with_proof(device, auth, cut, expected, proof)
    }

    fn retained_checkpoint(&self) -> Result<Option<rs_pass_sync_proto::RetainedProof>> {
        self.load_retained_checkpoint()
    }

    fn seed_retained(
        &self,
        device: DeviceId,
        auth: &dyn Authority,
        base: Cursor,
        first: &[u8],
        proof: &rs_pass_sync_proto::RetainedProof,
    ) -> Result<()> {
        self.seed_from_proof(device, auth, base, first, proof)
    }

    fn read_anchored(
        &self,
        device: DeviceId,
        auth: &dyn Authority,
        known: &Cursor,
    ) -> Result<LogRead> {
        folder_log::run("read", || {
            let bytes = self
                .read_file(&self.log_path(device), "read device log")?
                .map_err(io("read device log"))?;
            Ok(rs_pass_sync_proto::read_anchored_log(
                &bytes,
                auth,
                self.vault_id,
                device,
                known,
            )?)
        })
    }

    fn read_join(&self) -> Result<Option<JoinInfo>> {
        Self::read_join(self)
    }

    fn write_join(&self, join: &JoinInfo) -> Result<()> {
        Self::write_join(self, join)
    }

    fn replace_join(&self, join: &JoinInfo) -> Result<()> {
        Self::replace_join(self, join)
    }

    fn devices(&self) -> Result<Vec<DeviceId>> {
        Self::devices(self)
    }

    fn push(
        &self,
        device: DeviceId,
        auth: &dyn Authority,
        expected: &Cursor,
        frames: &[Vec<u8>],
    ) -> Result<()> {
        Self::push(self, device, auth, expected, frames)
    }

    fn read(
        &self,
        device: DeviceId,
        auth: &dyn Authority,
        known: Option<&Cursor>,
    ) -> Result<LogRead> {
        Self::read(self, device, auth, known)
    }
}

#[cfg(unix)]
fn sync_dir(dir: &Path) -> Result<()> {
    File::open(dir)
        .and_then(|d| d.sync_all())
        .map_err(io("sync directory"))
}

#[cfg(not(unix))]
#[expect(
    clippy::unnecessary_wraps,
    reason = "same signature as the unix variant"
)]
fn sync_dir(_dir: &Path) -> Result<()> {
    Ok(())
}
