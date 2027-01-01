//! Agent keys over the desktop session: the vault index while unlocked, a public-only cache
//! file while locked; signing while locked waits for the user to unlock.

use std::path::PathBuf;
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::thread;
use std::time::{Duration, Instant};

use rs_pass_model::{IndexTier, ItemId, ItemType};
use rs_pass_ssh_agent::{KeyEntry, KeyError, Keys, entry_from_public, private_key_for};
use rs_pass_vault::Scope;
use serde::{Deserialize, Serialize};
use ssh_key::PrivateKey;

use crate::state::Session;

const POLL: Duration = Duration::from_millis(200);

/// What the agent needs from the app; `AppHandle` in the app, a plain struct in tests.
pub(crate) trait AgentHost: Send + Sync + 'static {
    fn session(&self) -> &Session;
    fn cache(&self) -> &KeyCache;
    /// A signature waits for unlock (`waiting`), or stopped waiting.
    fn unlock_requested(&self, key_title: &str, waiting: bool);
    /// `ssh-add -x`.
    fn lock(&self);
}

pub(crate) struct DesktopKeys<H> {
    host: H,
    unlock_wait: Duration,
}

impl<H: AgentHost> DesktopKeys<H> {
    pub(crate) fn new(host: H, unlock_wait: Duration) -> Self {
        Self { host, unlock_wait }
    }
}

impl<H: AgentHost> Keys for DesktopKeys<H> {
    fn list(&self) -> Vec<KeyEntry> {
        current(self.host.session(), self.host.cache(), true)
    }

    fn private_key(&self, item: ItemId) -> Result<PrivateKey, KeyError> {
        let session = self.host.session();
        if !session.is_unlocked() {
            let title = self.host.cache().title_of(item).unwrap_or_default();
            self.host.unlock_requested(&title, true);
            let unlocked = wait_until(self.unlock_wait, || session.is_unlocked());
            self.host.unlock_requested(&title, false);
            if !unlocked {
                return Err(KeyError::Locked);
            }
        }
        let item = session
            .with_account(|a| Ok(a.holding(item).map(|v| v.get(item))))
            .map_err(|_| KeyError::Locked)?
            .ok_or(KeyError::NotFound)?
            .map_err(|_| KeyError::NotFound)?;
        private_key_for(&item)
    }

    fn lock(&self) {
        self.host.lock();
    }
}

/// Keys from the vault index while unlocked (stored in `cache` if `persist`), else the cache.
pub(crate) fn current(session: &Session, cache: &KeyCache, persist: bool) -> Vec<KeyEntry> {
    let all = session.with_account(|a| {
        Ok(a.vaults()
            .iter()
            .flat_map(|v| v.tiers(Scope::Active))
            .filter_map(entry_from_index)
            .collect::<Vec<_>>())
    });
    let Ok(entries) = all else {
        if rs_pass_vault::travel::hidden(&session.data_dir).map_or(true, |ids| !ids.is_empty()) {
            return Vec::new();
        }
        return cache.entries();
    };
    if persist {
        cache.store(&entries);
    }
    entries
}

/// Agent entry from the public index tier (no decryption); RSA and DSA are skipped.
fn entry_from_index(tier: &IndexTier) -> Option<KeyEntry> {
    if tier.item_type != ItemType::SshKey {
        return None;
    }
    entry_from_public(
        tier.id,
        &tier.title,
        tier.ssh_public_key.as_deref()?,
        &tier.ssh_hosts,
    )
    .ok()
}

/// Polls `done` until true or `timeout`. The agent calls `Keys` on a blocking thread.
fn wait_until(timeout: Duration, mut done: impl FnMut() -> bool) -> bool {
    let deadline = Instant::now() + timeout;
    loop {
        if done() {
            return true;
        }
        if Instant::now() >= deadline {
            return false;
        }
        thread::sleep(POLL);
    }
}

/// Public part of one key; the index tier holds the same data unencrypted by design.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct CachedKey {
    item: String,
    title: String,
    public_key: String,
    hosts: Vec<String>,
}

impl CachedKey {
    fn from_entry(entry: &KeyEntry) -> Option<Self> {
        Some(Self {
            item: entry.item.to_string(),
            title: entry.title.clone(),
            public_key: entry.public.to_openssh().ok()?,
            hosts: entry.hosts.clone(),
        })
    }

    fn entry(&self) -> Option<KeyEntry> {
        entry_from_public(
            self.item.parse().ok()?,
            &self.title,
            &self.public_key,
            &self.hosts,
        )
        .ok()
    }
}

/// Keys listed while locked, kept in an owner-only JSON file (`ssh-keys.json`).
#[derive(Debug)]
pub(crate) struct KeyCache {
    path: PathBuf,
    keys: Mutex<Vec<CachedKey>>,
}

impl KeyCache {
    /// Missing or unreadable file = no keys.
    pub(crate) fn load(path: PathBuf) -> Self {
        let keys = std::fs::read(&path)
            .ok()
            .and_then(|bytes| serde_json::from_slice(&bytes).ok())
            .unwrap_or_default();
        Self {
            path,
            keys: Mutex::new(keys),
        }
    }

    pub(crate) fn entries(&self) -> Vec<KeyEntry> {
        self.keys().iter().filter_map(CachedKey::entry).collect()
    }

    fn title_of(&self, item: ItemId) -> Option<String> {
        let id = item.to_string();
        self.keys()
            .iter()
            .find(|k| k.item == id)
            .map(|k| k.title.clone())
    }

    /// Writes only on change: clients list keys on every connection.
    pub(crate) fn store(&self, entries: &[KeyEntry]) {
        let next: Vec<CachedKey> = entries.iter().filter_map(CachedKey::from_entry).collect();
        let mut keys = self.keys();
        if *keys == next {
            return;
        }
        if self.write(&next).is_err() {
            super::log_failure("CACHEWRITE");
        }
        *keys = next;
    }

    /// Agent turned off: forget the keys and delete the file.
    pub(crate) fn clear(&self) {
        self.keys().clear();
        if let Err(e) = std::fs::remove_file(&self.path)
            && e.kind() != std::io::ErrorKind::NotFound
        {
            super::log_failure("CACHEREMOVE");
        }
    }

    fn write(&self, keys: &[CachedKey]) -> std::io::Result<()> {
        use std::io::Write as _;

        let json = serde_json::to_vec_pretty(keys)?;
        if let Some(dir) = self.path.parent() {
            std::fs::create_dir_all(dir)?;
        }
        let tmp = self.path.with_extension("json.tmp");
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create(true).truncate(true);
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
        options.open(&tmp)?.write_all(&json)?;
        std::fs::rename(&tmp, &self.path)
    }

    fn keys(&self) -> MutexGuard<'_, Vec<CachedKey>> {
        self.keys.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use rs_pass_model::{Item, ItemKind, SecretText, SshKey, Timestamp, VaultId};
    use rs_pass_ssh_agent::generate_ed25519;
    use rs_pass_vault::FileSecretKeyStore;
    use secrecy::SecretString;

    use super::*;
    use crate::commands::vault;

    const RSA_PUB: &str = "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAAAgQDhLEp/7FqZ3o2X7FeK6NZrzbJTpyKGSZJmhLtpPA2Cac/xarKxZvYKOws0FlSe0i0u0AJYj3qQNh1Yh+SIam9a6VcKlSCXOebz41sIxGF6ImYicaZhuRD7unqFAnqYGIyzCCkvQBib091MjEWa3YUA/5xwI+nTTy9XJ3tfkYXBEQ==";

    struct TestHost {
        session: Session,
        cache: KeyCache,
        unlock_requests: AtomicUsize,
    }

    impl AgentHost for Arc<TestHost> {
        fn session(&self) -> &Session {
            &self.session
        }

        fn cache(&self) -> &KeyCache {
            &self.cache
        }

        fn unlock_requested(&self, _: &str, waiting: bool) {
            if waiting {
                self.unlock_requests.fetch_add(1, Ordering::SeqCst);
            }
        }

        fn lock(&self) {
            self.session.lock();
        }
    }

    fn ssh_item(title: &str, public_key: String, private_key: &str) -> Item {
        Item {
            id: ItemId::new_random(),
            vault_id: VaultId::from_bytes([1; 16]),
            title: title.into(),
            tags: Vec::new(),
            favorite: false,
            notes: None,
            custom: Vec::new(),
            created: Timestamp(0),
            modified: Timestamp(0),
            deleted_at: None,
            attachments: rs_pass_model::Attachments::default(),
            kind: ItemKind::SshKey(SshKey {
                private_key: SecretText::from(private_key.to_owned()),
                public_key,
                fingerprint: String::new(),
                algorithm: String::new(),
                passphrase: None,
                hosts: vec!["*.example.com".into()],
            }),
        }
    }

    /// Unlocked vault with one Ed25519 key and one RSA key (not served).
    fn host(dir: &tempfile::TempDir) -> (Arc<TestHost>, ItemId, String) {
        let keys = Box::new(FileSecretKeyStore::new(dir.path().join("keys")));
        let session = Session::with_key_store(dir.path().join("vault.rspass"), keys);
        vault::create(&session, &SecretString::from("correct horse battery")).expect("vault");
        let key = generate_ed25519("git").expect("keygen");
        let ed = ssh_item("Git", key.public_openssh, &key.private_openssh);
        let id = ed.id;
        session
            .with_vault(|v| {
                v.put(ed)?;
                v.put(ssh_item("Old RSA", RSA_PUB.into(), ""))?;
                Ok(())
            })
            .expect("items");
        let host = Arc::new(TestHost {
            session,
            cache: KeyCache::load(dir.path().join("ssh-keys.json")),
            unlock_requests: AtomicUsize::new(0),
        });
        (host, id, key.fingerprint)
    }

    #[test]
    fn unlocked_lists_supported_keys_from_vault() {
        let dir = tempfile::tempdir().expect("tempdir");
        let (host, id, fingerprint) = host(&dir);
        let keys = DesktopKeys::new(Arc::clone(&host), Duration::ZERO);
        let listed = keys.list();
        assert_eq!(listed.len(), 1, "RSA key is not served");
        assert_eq!(listed[0].item, id);
        assert_eq!(listed[0].fingerprint(), fingerprint);
        assert_eq!(listed[0].hosts, ["*.example.com"]);
        let private = keys.private_key(id).expect("unlocked key");
        assert_eq!(private.public_key().key_data(), listed[0].public.key_data());
    }

    #[test]
    fn locked_lists_from_cache_file_after_restart() {
        let dir = tempfile::tempdir().expect("tempdir");
        let (host, _, _) = host(&dir);
        let keys = DesktopKeys::new(Arc::clone(&host), Duration::ZERO);
        let unlocked = keys.list();
        keys.lock();
        assert!(!host.session.is_unlocked());
        assert_eq!(keys.list(), unlocked);

        let path = dir.path().join("ssh-keys.json");
        assert_eq!(KeyCache::load(path.clone()).entries(), unlocked);
        let text = std::fs::read_to_string(&path).expect("cache file");
        assert!(text.contains("ssh-ed25519") && !text.contains("PRIVATE"));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = std::fs::metadata(&path).expect("meta").permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
        }
    }

    #[test]
    fn locked_signing_asks_unlock_then_fails_as_locked() {
        let dir = tempfile::tempdir().expect("tempdir");
        let (host, id, _) = host(&dir);
        let keys = DesktopKeys::new(Arc::clone(&host), Duration::ZERO);
        keys.list();
        keys.lock();
        assert_eq!(keys.private_key(id).map(|_| ()), Err(KeyError::Locked));
        assert_eq!(host.unlock_requests.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn clear_forgets_keys_and_file() {
        let dir = tempfile::tempdir().expect("tempdir");
        let (host, _, _) = host(&dir);
        current(&host.session, &host.cache, true);
        host.cache.clear();
        assert_eq!(host.cache.entries(), Vec::new());
        assert!(!dir.path().join("ssh-keys.json").exists());
    }
}
