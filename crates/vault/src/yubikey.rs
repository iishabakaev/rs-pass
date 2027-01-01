//! Device-local password and `YubiKey` unlock. The vault keeps its ordinary credentials.

mod manager;

use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read as _};
use std::path::{Path, PathBuf};

use rs_pass_crypto::{
    Aad, Kek, SEAL_OVERHEAD, Salt, SecretKey, open_yubikey_secret_key, seal_yubikey_secret_key,
};
use rs_pass_model::VaultId;
use secrecy::SecretString;

use crate::{header::Header, store::Store};

const MAGIC: &[u8; 4] = b"RPY1";
const SEALED_LEN: usize = 16 + SEAL_OVERHEAD;
const ENROLLMENT_LEN: usize = 4 + 1 + 16 + 16 + SEALED_LEN;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error(transparent)]
    Vault(#[from] crate::Error),
    #[error("YubiKey enrollment could not be accessed")]
    Store(#[source] io::Error),
    #[error("this vault has no YubiKey enrollment")]
    Absent,
    #[error(
        "the YubiKey enrollment is stale or damaged; unlock with the Emergency Kit and enroll again"
    )]
    Stale,
    #[error("remove the current YubiKey enrollment before adding another")]
    AlreadyEnrolled,
    #[error("choose YubiKey slot 1 or 2")]
    Slot,
    #[error("YubiKey Manager CLI (ykman) is unavailable")]
    ManagerMissing,
    #[error(
        "the YubiKey did not answer; connect one configured YubiKey and touch it when it flashes"
    )]
    Device,
    #[error("wrong master password or YubiKey")]
    Unlock,
}

impl From<rs_pass_crypto::Error> for Error {
    fn from(value: rs_pass_crypto::Error) -> Self {
        Self::Vault(crate::Error::from(value))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Status {
    Absent,
    Ready(u8),
    Stale,
}

pub struct EnrollmentStore {
    dir: PathBuf,
    vault: PathBuf,
}

pub struct PendingEnrollment {
    store: EnrollmentStore,
    path: PathBuf,
    bytes: [u8; ENROLLMENT_LEN],
}

impl fmt::Debug for EnrollmentStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EnrollmentStore").finish_non_exhaustive()
    }
}

impl fmt::Debug for PendingEnrollment {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PendingEnrollment").finish_non_exhaustive()
    }
}

impl EnrollmentStore {
    #[must_use]
    pub fn new(data_dir: &Path, vault: &Path) -> Self {
        Self {
            dir: data_dir.join("hardware-keys"),
            vault: vault.to_owned(),
        }
    }

    /// Read local enrollment metadata without contacting a key.
    ///
    /// # Errors
    /// Vault or enrollment storage is unreadable.
    pub fn status(&self) -> Result<Status, Error> {
        let header = self.header()?;
        self.status_for(&header)
    }

    /// Verify ordinary credentials and prepare a local wrap. The caller can check session
    /// state after touch and before publishing it.
    ///
    /// # Errors
    /// Invalid credentials or slot, live enrollment, storage error or unavailable key.
    pub fn prepare(
        self,
        slot: u8,
        password: &SecretString,
        secret_key: &SecretKey,
    ) -> Result<PendingEnrollment, Error> {
        let slot = validate_slot(slot)?;
        let header = self.header()?;
        header.check_kek(&header.kek(password, secret_key)?)?;
        if matches!(self.status_for(&header)?, Status::Ready(_)) {
            return Err(Error::AlreadyEnrolled);
        }
        let (salt, params) = header.kdf();
        let challenge = Salt::generate()?;
        let response = manager::respond(slot, challenge.as_bytes())?;
        let aad = Aad::yubikey_secret_key(header.vault_id.as_bytes(), slot);
        let sealed =
            seal_yubikey_secret_key(password, &response, &salt, &params, &aad, secret_key)?;
        let path = self.path(&header);
        let mut bytes = [0; ENROLLMENT_LEN];
        let mut tail = bytes.as_mut_slice();
        for field in [
            MAGIC.as_slice(),
            &[slot],
            salt.as_bytes(),
            challenge.as_bytes(),
            &sealed,
        ] {
            let (out, rest) = tail.split_at_mut(field.len());
            out.copy_from_slice(field);
            tail = rest;
        }
        Ok(PendingEnrollment {
            store: self,
            path,
            bytes,
        })
    }

    /// Read the token response and recover the ordinary credentials for this vault.
    ///
    /// # Errors
    /// Invalid password or key, absent/stale enrollment or unreadable storage.
    pub fn recover(&self, password: &SecretString) -> Result<(SecretKey, Kek), Error> {
        let header = self.header()?;
        let path = self.path(&header);
        let bytes = read(&path)?.ok_or(Error::Absent)?;
        let (slot, challenge, sealed) = fields(&bytes, &header)?;
        let (salt, params) = header.kdf();
        let response = manager::respond(slot, challenge)?;
        let aad = Aad::yubikey_secret_key(header.vault_id.as_bytes(), slot);
        let (key, kek) = open_yubikey_secret_key(password, &response, &salt, &params, &aad, sealed)
            .map_err(|e| match e {
                rs_pass_crypto::Error::Decrypt => Error::Unlock,
                other => other.into(),
            })?;
        if read(&path)? != Some(bytes) {
            return Err(Error::Stale);
        }
        let current = self.header()?;
        if current.vault_id != header.vault_id || current.kdf() != (salt, params) {
            return Err(Error::Stale);
        }
        current.check_kek(&kek)?;
        Ok((key, kek))
    }

    /// Remove the local wrap using ordinary credentials. The key can be absent or lost.
    ///
    /// # Errors
    /// Invalid credentials or inaccessible storage.
    pub fn remove(&self, password: &SecretString, secret_key: &SecretKey) -> Result<(), Error> {
        let _lock = lock(&self.dir).map_err(Error::Store)?;
        let header = self.header()?;
        header.check_kek(&header.kek(password, secret_key)?)?;
        remove_file(&self.path(&header)).map_err(Error::Store)
    }

    fn header(&self) -> Result<Header, Error> {
        Ok(Header::read(&Store::open(&self.vault)?)?)
    }

    fn path(&self, header: &Header) -> PathBuf {
        path(&self.dir, header.vault_id)
    }

    fn status_for(&self, header: &Header) -> Result<Status, Error> {
        match read(&self.path(header)) {
            Ok(None) => Ok(Status::Absent),
            Ok(Some(bytes)) => {
                Ok(fields(&bytes, header).map_or(Status::Stale, |(slot, ..)| Status::Ready(slot)))
            }
            Err(Error::Stale) => Ok(Status::Stale),
            Err(e) => Err(e),
        }
    }
}

impl PendingEnrollment {
    /// Publish the wrap atomically if it is still for this vault and no other enrollment won.
    ///
    /// # Errors
    /// Vault identity or salt changed, a competing enrollment succeeded or storage failed.
    pub fn commit(self) -> Result<(), Error> {
        let _lock = lock(&self.store.dir).map_err(Error::Store)?;
        let header = self.store.header()?;
        if self.store.path(&header) != self.path {
            return Err(Error::Stale);
        }
        fields(&self.bytes, &header)?;
        if matches!(self.store.status_for(&header)?, Status::Ready(_)) {
            return Err(Error::AlreadyEnrolled);
        }
        crate::locked::write_private(&self.path, &self.bytes).map_err(Error::Store)
    }
}

pub(crate) fn forget(data_dir: &Path, vault: VaultId) -> crate::Result<()> {
    let dir = data_dir.join("hardware-keys");
    let io = |source| crate::Error::Io {
        op: "forget YubiKey enrollment",
        source,
    };
    if dir.try_exists().map_err(io)? {
        let _lock = lock(&dir).map_err(io)?;
        remove_file(&path(&dir, vault)).map_err(io)?;
    }
    Ok(())
}

fn lock(dir: &Path) -> io::Result<File> {
    let mut builder = fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
    builder.create(dir)?;
    let file = OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(dir.join("enrollment.lock"))?;
    file.lock()?;
    Ok(file)
}

fn path(dir: &Path, vault: VaultId) -> PathBuf {
    dir.join(format!("{vault}.yubikey"))
}

fn remove_file(path: &Path) -> io::Result<()> {
    match fs::remove_file(path) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        result => result,
    }
}

fn read(path: &Path) -> Result<Option<[u8; ENROLLMENT_LEN]>, Error> {
    let mut file = match File::open(path) {
        Ok(file) => file,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(Error::Store(e)),
    };
    let mut bytes = [0; ENROLLMENT_LEN];
    file.read_exact(&mut bytes).map_err(|e| {
        if e.kind() == io::ErrorKind::UnexpectedEof {
            Error::Stale
        } else {
            Error::Store(e)
        }
    })?;
    if file.read(&mut [0]).map_err(Error::Store)? != 0 {
        return Err(Error::Stale);
    }
    Ok(Some(bytes))
}

fn fields<'a>(
    bytes: &'a [u8; ENROLLMENT_LEN],
    header: &Header,
) -> Result<(u8, &'a [u8; 16], &'a [u8]), Error> {
    let (magic, rest) = bytes.split_at(4);
    let (slot, rest) = rest.split_first().ok_or(Error::Stale)?;
    let (salt, rest) = rest.split_at(16);
    let (challenge, sealed) = rest.split_at(16);
    if magic != MAGIC || salt != header.kdf().0.as_bytes() || validate_slot(*slot).is_err() {
        return Err(Error::Stale);
    }
    Ok((
        *slot,
        challenge.try_into().map_err(|_| Error::Stale)?,
        sealed,
    ))
}

fn validate_slot(slot: u8) -> Result<u8, Error> {
    if matches!(slot, 1 | 2) {
        Ok(slot)
    } else {
        Err(Error::Slot)
    }
}
