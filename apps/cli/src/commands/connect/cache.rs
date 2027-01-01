//! Read-only vault caches: opened and re-synced on a dedicated thread (blocking network I/O),
//! read from `spawn_blocking`.

use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use rs_pass_model::VaultId;
use rs_pass_vault::{ServiceAccount, Vault};

use super::http::ApiError;

/// One slot per vault of the token; `None` until its first sync.
#[derive(Debug)]
pub(super) struct Cache {
    vaults: Vec<(VaultId, Mutex<Option<Vault>>)>,
    ready: AtomicBool,
}

impl Cache {
    pub(super) fn new(ids: &[VaultId]) -> Self {
        Self {
            vaults: ids.iter().map(|id| (*id, Mutex::new(None))).collect(),
            ready: AtomicBool::new(false),
        }
    }

    pub(super) fn ids(&self) -> Vec<VaultId> {
        self.vaults.iter().map(|(id, _)| *id).collect()
    }

    /// Every vault has a usable cache.
    pub(super) fn ready(&self) -> bool {
        self.ready.load(Ordering::Acquire)
    }

    fn slot(&self, id: VaultId) -> Option<MutexGuard<'_, Option<Vault>>> {
        let (_, slot) = self.vaults.iter().find(|(v, _)| *v == id)?;
        Some(slot.lock().unwrap_or_else(PoisonError::into_inner))
    }

    /// Runs `read` on vault `id` off the async runtime; `None` from it = not found.
    pub(super) async fn read<T: Send + 'static>(
        self: &Arc<Self>,
        id: VaultId,
        read: impl FnOnce(&Vault) -> Option<T> + Send + 'static,
    ) -> Result<T, ApiError> {
        let cache = Arc::clone(self);
        tokio::task::spawn_blocking(move || {
            let slot = cache.slot(id).ok_or(ApiError::NotFound)?;
            let vault = slot.as_ref().ok_or(ApiError::Unavailable)?;
            read(vault).ok_or(ApiError::NotFound)
        })
        .await
        .unwrap_or(Err(ApiError::Unavailable))
    }
}

/// Opens every vault, then syncs them every `every`, forever. Failures are logged and retried.
pub(super) fn refresh(cache: &Cache, account: &ServiceAccount, state: &Path, every: Duration) {
    loop {
        let mut all = true;
        for (id, entry) in &cache.vaults {
            let mut slot = entry.lock().unwrap_or_else(PoisonError::into_inner);
            let result = if let Some(vault) = slot.as_mut() {
                vault.sync_now().map(drop)
            } else {
                // Reads return unavailable while the first full pull is in progress.
                drop(slot);
                let opened = account.open(*id, state);
                slot = entry.lock().unwrap_or_else(PoisonError::into_inner);
                opened.map(|vault| *slot = Some(vault))
            };
            if let Err(error) = result {
                if error.denies_service_access() {
                    *slot = None;
                }
                eprintln!("vault {id}: sync failed: {error}");
            }
            if slot.is_none() {
                cache.ready.store(false, Ordering::Release);
                all = false;
            }
        }
        if all && !cache.ready.swap(true, Ordering::AcqRel) {
            eprintln!("ready: {} vaults synced", cache.vaults.len());
        }
        std::thread::sleep(every);
    }
}
