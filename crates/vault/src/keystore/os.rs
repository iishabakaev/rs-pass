//! OS credential store via `keyring-core`: macOS Keychain, iOS data-protection keychain (this
//! device only, never in backups), Windows Credential Manager.

mod entry;

use std::path::Path;
use std::sync::Arc;

use base32ct::{Base32Unpadded, Encoding};
use entry::{Backend, Entry};
use keyring_core::CredentialStore;
use rs_pass_crypto::{Kek, SecretKey};
use rs_pass_model::{Hlc, VaultId};
use secrecy::{ExposeSecret, SecretString};

use super::{SecretKeyStore, create_private_dir, head_text, io_error, parse_head};
use crate::header::Header;
use crate::store::Store;
use crate::{Error, Result};

const LEGACY: &str = "rs-pass";

/// One service per local profile. Shared vaults keep the same id across accounts.
pub struct OsKeyring {
    store: Backend,
    service: String,
}

impl core::fmt::Debug for OsKeyring {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("OsKeyring")
            .field("vendor", &self.store.vendor())
            .finish_non_exhaustive()
    }
}

impl OsKeyring {
    /// Use the same profile as [`crate::default_key_dir`], even for an external vault.
    ///
    /// # Errors
    /// [`Error::KeyStore`] if the profile or credential store is unavailable.
    pub fn new() -> Result<Self> {
        let dir =
            crate::default_data_dir().ok_or_else(|| Error::KeyStore("no data directory".into()))?;
        Self::for_profile(&dir)
    }

    /// Use the caller's data directory, including an app group container on mobile.
    ///
    /// # Errors
    /// As [`Self::new`].
    pub fn for_profile(dir: &Path) -> Result<Self> {
        #[cfg(feature = "test-util")]
        if let Some(root) = std::env::var_os("RS_PASS_TEST_KEYRING") {
            return Self::for_tests(Path::new(&root), dir);
        }
        Ok(Self {
            store: Backend::Native(platform_store()?),
            service: service(dir)?,
        })
    }

    /// Shared synthetic OS store, usable across CLI processes.
    ///
    /// # Errors
    /// The profile directory is unavailable.
    #[cfg(feature = "test-util")]
    pub fn for_tests(root: &Path, profile: &Path) -> Result<Self> {
        Ok(Self {
            store: Backend::Fixture(root.to_owned()),
            service: service(profile)?,
        })
    }

    fn key(&self, service: &str, vault: VaultId) -> Result<Entry> {
        self.store.entry(service, &vault.to_string())
    }

    fn head(&self, service: &str, vault: VaultId) -> Result<Entry> {
        self.store.entry(service, &format!("{vault}.head"))
    }

    fn forgotten(&self, vault: VaultId) -> Result<Entry> {
        self.store
            .entry(&self.service, &format!("{vault}.forgotten"))
    }

    fn legacy_key(&self, id: VaultId) -> Result<Option<SecretKey>> {
        if self.forgotten(id)?.read()?.is_some() {
            return Ok(None);
        }
        Ok(self
            .key(LEGACY, id)?
            .read()?
            .and_then(|text| SecretKey::parse(&text).ok()))
    }

    fn migrate(&self, id: VaultId, key: &SecretKey) -> Result<()> {
        // A rekey or deletion may have completed during password verification.
        if self.load(id)?.is_some() || self.forgotten(id)?.read()?.is_some() {
            return Ok(());
        }
        // A failed head copy must leave migration retryable. Never replace a
        // profile head already established by a guarded unlock.
        if self.load_head(id)?.is_none()
            && let Some(head) = self.head(LEGACY, id)?.read()?
        {
            self.save_head(id, parse_head(&head)?)?;
        }
        self.save(id, key)
    }

    fn unlock_with(
        &self,
        path: &Path,
        derive: impl FnOnce(&Header, &SecretKey) -> Result<Kek>,
    ) -> Result<Option<(SecretKey, Kek)>> {
        let store = Store::open_metadata(path)?;
        let header = Header::read(&store)?;
        let id = header.vault_id;
        if let Some(key) = self.load(id)? {
            let kek = derive(&header, &key)?;
            header.check_kek(&kek)?;
            return Ok(Some((key, kek)));
        }
        let Some(key) = self.legacy_key(id)? else {
            return Ok(None);
        };
        let kek = derive(&header, &key)?;
        match header.open(&store, &kek) {
            Ok(_) => self.migrate(id, &key)?,
            Err(Error::Unlock) => return Ok(None),
            Err(e) => return Err(e),
        }
        Ok(Some((key, kek)))
    }
}

fn service(dir: &Path) -> Result<String> {
    // The profile can be absent on first launch, before creating Personal.
    if !dir.try_exists().map_err(|e| io_error(&e))? {
        create_private_dir(dir).map_err(|e| io_error(&e))?;
    }
    let profile = dir.canonicalize().map_err(|e| io_error(&e))?;
    #[cfg(windows)]
    let name = {
        use std::os::windows::ffi::OsStrExt as _;
        let bytes: Vec<_> = profile
            .as_os_str()
            .encode_wide()
            .flat_map(u16::to_le_bytes)
            .collect();
        Base32Unpadded::encode_string(&bytes)
    };
    #[cfg(not(windows))]
    let name = Base32Unpadded::encode_string(profile.as_os_str().as_encoded_bytes());
    Ok(format!("rs-pass.profile.{name}"))
}

#[cfg(target_os = "macos")]
fn platform_store() -> Result<Arc<CredentialStore>> {
    let store: Arc<CredentialStore> =
        apple_native_keyring_store::keychain::Store::new().map_err(sanitize)?;
    Ok(store)
}

#[cfg(target_os = "windows")]
fn platform_store() -> Result<Arc<CredentialStore>> {
    let store: Arc<CredentialStore> =
        windows_native_keyring_store::Store::new().map_err(sanitize)?;
    Ok(store)
}

#[cfg(target_os = "ios")]
fn platform_store() -> Result<Arc<CredentialStore>> {
    let store: Arc<CredentialStore> =
        apple_native_keyring_store::protected::Store::new().map_err(sanitize)?;
    Ok(store)
}

#[cfg(not(any(target_os = "macos", target_os = "ios", target_os = "windows")))]
fn platform_store() -> Result<Arc<CredentialStore>> {
    Err(Error::KeyStore(
        "no supported OS credential store on this platform".into(),
    ))
}

/// Keyring errors may carry the stored bytes (`BadEncoding`); never pass those on.
fn sanitize(e: keyring_core::Error) -> Error {
    use keyring_core::Error as K;
    Error::KeyStore(match e {
        K::BadEncoding(_) | K::BadDataFormat(..) => "stored Secret Key is malformed".into(),
        K::Ambiguous(_) => "several matching credentials".into(),
        K::NoEntry => "no stored Secret Key".into(),
        other => other.to_string(),
    })
}

impl SecretKeyStore for OsKeyring {
    fn load(&self, vault: VaultId) -> Result<Option<SecretKey>> {
        self.key(&self.service, vault)?
            .read()?
            .map(|text| SecretKey::parse(&text).map_err(Error::from))
            .transpose()
    }

    fn unlock_stored(
        &self,
        path: &Path,
        password: &SecretString,
    ) -> Result<Option<(SecretKey, Kek)>> {
        self.unlock_with(path, |header, key| header.kek(password, key))
    }

    fn save(&self, vault: VaultId, key: &SecretKey) -> Result<()> {
        self.key(&self.service, vault)?
            .write(key.to_text().expose_secret())
    }

    fn forget(&self, vault: VaultId) -> Result<()> {
        // Otherwise restoring a file could silently recover a deliberately forgotten key.
        self.forgotten(vault)?.write("1")?;
        self.key(&self.service, vault)?.delete()?;
        self.head(&self.service, vault)?.delete()
    }

    fn load_head(&self, vault: VaultId) -> Result<Option<Hlc>> {
        self.head(&self.service, vault)?
            .read()?
            .map(|text| parse_head(&text))
            .transpose()
    }

    fn save_head(&self, vault: VaultId, head: Hlc) -> Result<()> {
        self.head(&self.service, vault)?.write(&head_text(head))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Vault;

    #[test]
    fn keyring_reuses_one_derivation_for_migration_and_subsequent_unlocks() -> Result<()> {
        let dir = tempfile::tempdir().map_err(|e| io_error(&e))?;
        let path = dir.path().join("vault.rspass");
        let password = SecretString::from("fixture");
        let (vault, kit) = Vault::create_for_tests(&path, &password)?;
        let id = vault.id();
        drop(vault);
        let ring = OsKeyring::for_tests(&dir.path().join("ring"), dir.path())?;
        ring.key(LEGACY, id)?
            .write(kit.secret_key.to_text().expose_secret())?;
        for _ in 0..2 {
            let mut calls = 0;
            let (_, kek) = ring
                .unlock_with(&path, |header, key| {
                    calls += 1;
                    header.kek(&password, key)
                })?
                .expect("checked credentials");
            let opened = Vault::unlock_with_key(&path, &kek)?;
            assert_eq!(opened.id(), id);
            assert_eq!(calls, 1);
            assert!(ring.load(id)?.is_some());
        }
        Ok(())
    }
}
