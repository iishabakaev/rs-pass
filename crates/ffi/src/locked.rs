//! Locked reader for suggestions before unlock: index tiers via the device suggest key.

use std::ffi::OsString;
use std::io::{ErrorKind, Read as _};
use std::path::{Path, PathBuf};
use std::time::SystemTime;

use rs_pass_autofill::rank_app;
use rs_pass_vault::{LockedVault, Scope};

use crate::suggest::{self, Identity, Suggestion, Target};
use crate::{FfiError, Result};

/// Every vault of the data dir that has a locked index; index tiers only, wiped on drop.
#[derive(Debug, uniffi::Object)]
pub struct LockedAccount {
    vaults: Vec<LockedVault>,
    data_dir: PathBuf,
    sources: Sources,
}

#[uniffi::export]
impl LockedAccount {
    /// Open every vault with a locked index; vaults without one are skipped.
    ///
    /// # Errors
    /// [`FfiError::WrongKey`] if the suggest key does not open a locked index;
    /// [`FfiError::Invalid`] if a record fails verification; [`FfiError::Storage`].
    #[uniffi::constructor]
    pub fn open(data_dir: &str, suggest_key: Vec<u8>) -> Result<Self> {
        let key = crate::suggest_key(suggest_key)?;
        let data_dir = Path::new(data_dir);
        // Before reading: a change in between shows as stale later, never the reverse.
        let sources = Sources::read(data_dir)?;
        let mut vaults = Vec::new();
        for file in rs_pass_vault::vaults_in(data_dir)? {
            match LockedVault::open(&file.path, data_dir, &key) {
                Ok(vault) => vaults.push(vault),
                Err(rs_pass_vault::Error::Io { source, .. })
                    if source.kind() == ErrorKind::NotFound => {}
                Err(rs_pass_vault::Error::TravelHidden) => {}
                Err(e) => return Err(FfiError::from(e)),
            }
        }
        Ok(Self {
            vaults,
            data_dir: data_dir.to_path_buf(),
            sources,
        })
    }

    /// A vault or locked index file changed (or appeared, or went) since [`Self::open`]: open
    /// a new one. Cheap (file headers and metadata), so a provider keeps one instance and asks
    /// this per request. True if the files cannot be read.
    #[must_use]
    pub fn stale(&self) -> bool {
        Sources::read(&self.data_dir).map_or(true, |now| now != self.sources)
    }

    /// Logins and passkeys for `target`, best first.
    #[must_use]
    pub fn suggestions(&self, target: &Target) -> Vec<Suggestion> {
        let all = self
            .visible()
            .flat_map(|v| {
                let ranked = match target {
                    Target::Web { url } => v.rank(url),
                    Target::App { package } => rank_app(package, v.tiers(Scope::Active)),
                };
                suggest::suggest_ranked(v.id(), ranked, v.tiers(Scope::Active), target)
            })
            .collect();
        suggest::finish(all)
    }

    /// Fuzzy search over index tiers; password and passkey entries of each matching login.
    #[must_use]
    pub fn search(&self, query: &str) -> Vec<Suggestion> {
        self.visible()
            .flat_map(|v| suggest::entries(v.id(), &v.search(query, Scope::Active)))
            .collect()
    }

    /// Every login host + username and every passkey, for `ASCredentialIdentityStore`.
    #[must_use]
    pub fn identities(&self) -> Vec<Identity> {
        self.visible()
            .flat_map(|v| suggest::identities(v.id(), &v.list(Scope::Active)))
            .collect()
    }
}

impl LockedAccount {
    fn visible(&self) -> impl Iterator<Item = &LockedVault> {
        let hidden = crate::personal_id(&self.data_dir)
            .ok()
            .filter(|id| *id == self.sources.personal)
            .and_then(|_| rs_pass_vault::travel::hidden(&self.data_dir).ok());
        self.vaults.iter().filter(move |vault| {
            hidden
                .as_ref()
                .is_some_and(|ids| !ids.contains(&vault.id()))
        })
    }
}

/// What a [`LockedAccount`] was read from: each vault file's SQLite file change counter and
/// each locked index file's size and modification time.
#[derive(Debug, PartialEq, Eq)]
struct Sources {
    personal: Option<rs_pass_model::VaultId>,
    vaults: Vec<(PathBuf, Option<[u8; 4]>)>,
    indexes: Vec<(OsString, u64, Option<SystemTime>)>,
}

impl Sources {
    fn read(data_dir: &Path) -> Result<Self> {
        let personal = crate::personal_id(data_dir)?;
        let vaults = rs_pass_vault::vaults_in(data_dir)?
            .into_iter()
            .map(|file| {
                let counter = change_counter(&file.path);
                (file.path, counter)
            })
            .collect();
        let mut indexes: Vec<_> = match std::fs::read_dir(data_dir.join("locked")) {
            Ok(entries) => entries
                .filter_map(|entry| {
                    let entry = entry.ok()?;
                    let meta = entry.metadata().ok()?;
                    Some((entry.file_name(), meta.len(), meta.modified().ok()))
                })
                .collect(),
            Err(e) if e.kind() == ErrorKind::NotFound => Vec::new(),
            Err(e) => {
                return Err(FfiError::Storage {
                    reason: e.to_string(),
                });
            }
        };
        indexes.sort();
        Ok(Self {
            personal,
            vaults,
            indexes,
        })
    }
}

/// SQLite header bytes 24..28: incremented by every committed write in rollback journal mode,
/// which vault files use (`docs/tech/sync.md` § Local store).
fn change_counter(path: &Path) -> Option<[u8; 4]> {
    let mut header = [0; 28];
    std::fs::File::open(path)
        .ok()?
        .read_exact(&mut header)
        .ok()?;
    header.get(24..)?.try_into().ok()
}
