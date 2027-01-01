//! Secret Key kept on a known device, so unlock asks only for the password
//! (`docs/tech/security.md` § Secret Key on device).

#[cfg(feature = "os-keyring")]
mod os;

use std::fs;
use std::io::{ErrorKind, Write as _};
use std::path::{Path, PathBuf};

use rs_pass_crypto::{Kek, SecretKey};
use rs_pass_model::{Hlc, VaultId};
use secrecy::{ExposeSecret, SecretString};
use zeroize::Zeroizing;

#[cfg(feature = "os-keyring")]
pub use os::OsKeyring;

use crate::{Error, Result, Vault};

/// Device-local storage of Secret Keys, one per profile and vault.
pub trait SecretKeyStore {
    /// Only this profile's entry. Use [`Self::unlock_stored`] for password unlock.
    ///
    /// # Errors
    /// [`Error::KeyStore`] if the store is unreachable; crypto error if the stored text is malformed.
    fn load(&self, vault: VaultId) -> Result<Option<SecretKey>>;

    /// Return checked credentials, or `None` to ask for a Secret Key. A store with
    /// older, unscoped entries can verify them against this file before migration.
    ///
    /// # Errors
    /// As [`Self::load`] and [`Vault::unlock_key`].
    fn unlock_stored(
        &self,
        path: &Path,
        password: &SecretString,
    ) -> Result<Option<(SecretKey, Kek)>> {
        let Some(key) = self.load(Vault::peek_id(path)?)? else {
            return Ok(None);
        };
        let kek = Vault::unlock_key(path, password, &key)?;
        Ok(Some((key, kek)))
    }

    /// Store or replace.
    ///
    /// # Errors
    /// [`Error::KeyStore`].
    fn save(&self, vault: VaultId, key: &SecretKey) -> Result<()>;

    /// Remove the Secret Key and rollback head of `vault`; no error if absent.
    ///
    /// # Errors
    /// [`Error::KeyStore`].
    fn forget(&self, vault: VaultId) -> Result<()>;

    /// Rollback guard: highest record clock this device saw in `vault` (`Vault::guard_rollback`).
    /// Default: not supported, no guard.
    ///
    /// # Errors
    /// [`Error::KeyStore`].
    fn load_head(&self, _vault: VaultId) -> Result<Option<Hlc>> {
        Ok(None)
    }

    /// # Errors
    /// [`Error::KeyStore`].
    fn save_head(&self, _vault: VaultId, _head: Hlc) -> Result<()> {
        Ok(())
    }
}

pub(crate) fn head_text(head: Hlc) -> String {
    format!("{}.{}", head.wall_ms(), head.counter())
}

pub(crate) fn parse_head(text: &str) -> Result<Hlc> {
    let malformed = || Error::KeyStore("stored rollback head is malformed".into());
    let (wall, counter) = text.trim().split_once('.').ok_or_else(malformed)?;
    Ok(Hlc::new(
        wall.parse().map_err(|_| malformed())?,
        counter.parse().map_err(|_| malformed())?,
    ))
}

fn io_error(e: &std::io::Error) -> Error {
    Error::KeyStore(e.kind().to_string())
}

/// One file per vault, `<dir>/<vault id>.secret-key`, mode 0600 in a 0700 directory
/// on Unix. Fallback where no OS credential store is available.
#[derive(Debug, Clone)]
pub struct FileSecretKeyStore {
    dir: PathBuf,
}

impl FileSecretKeyStore {
    /// `dir` should be the per-user app data directory.
    #[must_use]
    pub fn new(dir: PathBuf) -> Self {
        Self { dir }
    }

    fn path(&self, vault: VaultId) -> PathBuf {
        self.dir.join(format!("{vault}.secret-key"))
    }

    fn head_path(&self, vault: VaultId) -> PathBuf {
        self.dir.join(format!("{vault}.head"))
    }

    fn write_private(&self, vault: VaultId, text: &str) -> std::io::Result<()> {
        write_file(&self.path(vault), text)
    }
}

fn create_private_dir(dir: &Path) -> std::io::Result<()> {
    let mut builder = fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
    builder.create(dir)
}

/// Owner-only file, written via temp file + fsync + rename.
fn write_file(final_path: &std::path::Path, text: &str) -> std::io::Result<()> {
    let final_path = final_path.to_path_buf();
    let mut tmp = final_path.clone().into_os_string();
    tmp.push(".tmp");
    let tmp = PathBuf::from(tmp);
    let mut options = fs::OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    let mut file = options.open(&tmp)?;
    #[cfg(unix)]
    file.set_permissions(std::os::unix::fs::PermissionsExt::from_mode(0o600))?;
    file.write_all(text.as_bytes())?;
    file.sync_all()?;
    fs::rename(&tmp, &final_path)
}

impl SecretKeyStore for FileSecretKeyStore {
    fn load(&self, vault: VaultId) -> Result<Option<SecretKey>> {
        match fs::read_to_string(self.path(vault)) {
            Ok(text) => Ok(Some(SecretKey::parse(Zeroizing::new(text).trim())?)),
            Err(e) if e.kind() == ErrorKind::NotFound => Ok(None),
            Err(e) => Err(io_error(&e)),
        }
    }

    fn save(&self, vault: VaultId, key: &SecretKey) -> Result<()> {
        create_private_dir(&self.dir).map_err(|e| io_error(&e))?;
        self.write_private(vault, key.to_text().expose_secret())
            .map_err(|e| io_error(&e))
    }

    fn forget(&self, vault: VaultId) -> Result<()> {
        for path in [self.path(vault), self.head_path(vault)] {
            match fs::remove_file(path) {
                Err(e) if e.kind() != ErrorKind::NotFound => return Err(io_error(&e)),
                _ => {}
            }
        }
        Ok(())
    }

    fn load_head(&self, vault: VaultId) -> Result<Option<Hlc>> {
        match fs::read_to_string(self.head_path(vault)) {
            Ok(text) => parse_head(&text).map(Some),
            Err(e) if e.kind() == ErrorKind::NotFound => Ok(None),
            Err(e) => Err(io_error(&e)),
        }
    }

    fn save_head(&self, vault: VaultId, head: Hlc) -> Result<()> {
        create_private_dir(&self.dir).map_err(|e| io_error(&e))?;
        write_file(&self.head_path(vault), &head_text(head)).map_err(|e| io_error(&e))
    }
}

/// Process-memory store for tests.
#[cfg(feature = "test-util")]
#[derive(Debug, Default)]
pub struct MemorySecretKeyStore(
    std::sync::Mutex<std::collections::HashMap<VaultId, secrecy::SecretString>>,
    std::sync::Mutex<std::collections::HashMap<VaultId, Hlc>>,
);

#[cfg(feature = "test-util")]
impl MemorySecretKeyStore {
    fn keys(
        &self,
    ) -> std::sync::MutexGuard<'_, std::collections::HashMap<VaultId, secrecy::SecretString>> {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

#[cfg(feature = "test-util")]
impl SecretKeyStore for MemorySecretKeyStore {
    fn load(&self, vault: VaultId) -> Result<Option<SecretKey>> {
        self.keys()
            .get(&vault)
            .map(|text| SecretKey::parse(text.expose_secret()).map_err(Error::from))
            .transpose()
    }

    fn save(&self, vault: VaultId, key: &SecretKey) -> Result<()> {
        self.keys().insert(vault, key.to_text());
        Ok(())
    }

    fn forget(&self, vault: VaultId) -> Result<()> {
        self.keys().remove(&vault);
        self.1
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(&vault);
        Ok(())
    }

    fn load_head(&self, vault: VaultId) -> Result<Option<Hlc>> {
        let heads = self
            .1
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        Ok(heads.get(&vault).copied())
    }

    fn save_head(&self, vault: VaultId, head: Hlc) -> Result<()> {
        let mut heads = self
            .1
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        heads.insert(vault, head);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn file_store_round_trips_and_forgets() -> Result<()> {
        let dir = tempfile::tempdir().map_err(|e| io_error(&e))?;
        let store = FileSecretKeyStore::new(dir.path().join("keys"));
        let (vault, key) = (VaultId::new_random(), SecretKey::generate()?);
        assert!(store.load(vault)?.is_none());
        store.save(vault, &key)?;
        let loaded = store
            .load(vault)?
            .ok_or(Error::KeyStore("missing".into()))?;
        assert_eq!(
            loaded.to_text().expose_secret(),
            key.to_text().expose_secret()
        );
        store.save_head(vault, Hlc::new(1, 0))?;
        store.forget(vault)?;
        store.forget(vault)?;
        assert!(store.load(vault)?.is_none());
        assert!(store.load_head(vault)?.is_none());
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn file_store_is_owner_only() -> Result<()> {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().map_err(|e| io_error(&e))?;
        let store = FileSecretKeyStore::new(dir.path().join("keys"));
        let vault = VaultId::new_random();
        store.save(vault, &SecretKey::generate()?)?;
        let mode = |p: &std::path::Path| {
            fs::metadata(p)
                .map(|m| m.permissions().mode() & 0o777)
                .map_err(|e| io_error(&e))
        };
        assert_eq!(mode(&store.path(vault))?, 0o600);
        assert_eq!(mode(&dir.path().join("keys"))?, 0o700);
        Ok(())
    }
}
