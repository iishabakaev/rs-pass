//! Both the OS and the cross-process test fixture address entries by (service, user).

use std::sync::Arc;

use keyring_core::CredentialStore;
use zeroize::Zeroizing;

use super::sanitize;
use crate::Result;
#[cfg(feature = "test-util")]
use crate::keystore::{io_error, write_file};

pub(super) enum Backend {
    Native(Arc<CredentialStore>),
    #[cfg(feature = "test-util")]
    Fixture(std::path::PathBuf),
}

impl Backend {
    pub(super) fn vendor(&self) -> String {
        match self {
            Self::Native(store) => store.vendor(),
            #[cfg(feature = "test-util")]
            Self::Fixture(_) => "fixture".into(),
        }
    }

    pub(super) fn entry(&self, service: &str, user: &str) -> Result<Entry> {
        match self {
            Self::Native(store) => {
                // iOS: never migrated to another device or restored from backups.
                let ios = std::collections::HashMap::from([(
                    "access-policy",
                    "when-unlocked-this-device-only",
                )]);
                let modifiers = cfg!(target_os = "ios").then_some(&ios);
                store
                    .build(service, user, modifiers)
                    .map(Entry::Native)
                    .map_err(sanitize)
            }
            #[cfg(feature = "test-util")]
            Self::Fixture(root) => Ok(Entry::Fixture(root.join(service).join(user))),
        }
    }
}

pub(super) enum Entry {
    Native(keyring_core::Entry),
    #[cfg(feature = "test-util")]
    Fixture(std::path::PathBuf),
}

impl Entry {
    pub(super) fn read(&self) -> Result<Option<Zeroizing<String>>> {
        match self {
            Self::Native(entry) => match entry.get_password() {
                Ok(text) => Ok(Some(Zeroizing::new(text))),
                Err(keyring_core::Error::NoEntry) => Ok(None),
                Err(e) => Err(sanitize(e)),
            },
            #[cfg(feature = "test-util")]
            Self::Fixture(path) => match std::fs::read_to_string(path) {
                Ok(text) => Ok(Some(Zeroizing::new(text))),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
                Err(e) => Err(io_error(&e)),
            },
        }
    }

    pub(super) fn write(&self, text: &str) -> Result<()> {
        match self {
            Self::Native(entry) => entry.set_password(text).map_err(sanitize),
            #[cfg(feature = "test-util")]
            Self::Fixture(path) => {
                if let Some(dir) = path.parent() {
                    std::fs::create_dir_all(dir).map_err(|e| io_error(&e))?;
                }
                write_file(path, text).map_err(|e| io_error(&e))
            }
        }
    }

    pub(super) fn delete(&self) -> Result<()> {
        match self {
            Self::Native(entry) => match entry.delete_credential() {
                Ok(()) | Err(keyring_core::Error::NoEntry) => Ok(()),
                Err(e) => Err(sanitize(e)),
            },
            #[cfg(feature = "test-util")]
            Self::Fixture(path) => match std::fs::remove_file(path) {
                Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(io_error(&e)),
                _ => Ok(()),
            },
        }
    }
}
