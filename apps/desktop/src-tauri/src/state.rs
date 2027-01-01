//! Managed state: the unlocked account (its vaults), device key store, clipboard.

mod account;
#[cfg(desktop)]
mod locked;
mod setup;

use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;
#[cfg(desktop)]
use std::time::Instant as ActivityClock;
#[cfg(mobile)]
use std::time::SystemTime as ActivityClock;

use rs_pass_model::{ItemId, VaultId};
use rs_pass_vault::{FileSecretKeyStore, OsKeyring, SecretKeyStore, Settings, Vault};
use zeroize::Zeroizing;

pub use account::Account;
pub(crate) use setup::PendingCode;

use crate::biometric::{Biometric, HardwareKeyStore, NoStore};
use crate::bridge::diagnostics::ExtensionDiagnostics;
use crate::clipboard::SecureClipboard;
use crate::error::{CommandError, CommandResult, ErrorCode};
use crate::favicons::Favicons;
use crate::p2p::P2pRuntime;
use crate::prefs::PrefsFile;
use crate::sync::SyncRuntime;
use rs_pass_vault::guard::SecretGuard;

/// Contents of the file picked for import and its `KeePass` key file, read at pick time and
/// kept until the import runs or the vault locks.
#[derive(Default)]
pub struct PendingImport {
    pub file: Option<Zeroizing<Vec<u8>>>,
    pub keyfile: Option<Zeroizing<Vec<u8>>>,
}

pub struct Session {
    /// Personal vault; further vaults of the account live in `data_dir/vaults/`.
    pub vault_path: PathBuf,
    pub data_dir: PathBuf,
    pub key_store: Box<dyn SecretKeyStore + Send + Sync>,
    pub clipboard: SecureClipboard,
    account: Mutex<Option<Account>>,
    #[cfg(desktop)]
    locked_indexes: Mutex<Option<locked::LockedIndexes>>,
    /// Last settings read from the vault; used while locked (auto-lock watcher, copy delay).
    settings: Mutex<Settings>,
    /// Last unlock or user input the UI reported (`vault_activity`); idle fallback where the
    /// OS idle time is unavailable.
    activity: Mutex<ActivityClock>,
    /// Bumped whenever the open account changes (unlock, lock, rekey, re-join), so work that
    /// let go of the lock can tell it no longer applies.
    generation: AtomicU64,
    /// Service startup reads the account itself, so it cannot run under the slot lock.
    services: Mutex<()>,
    import: Mutex<PendingImport>,
    code: Arc<Mutex<Option<PendingCode>>>,
    #[cfg(any(target_os = "ios", test))]
    setup_epoch: AtomicU64,
    pub(crate) clear_native_pending: Option<Box<dyn Fn() -> CommandResult<()> + Send + Sync>>,
    pub prefs: PrefsFile,
    pub sync: SyncRuntime,
    pub guard: SecretGuard,
    /// AI agent approvals remembered for a while ("Allow this command").
    pub agent_grants: crate::agents::Grants,
    pub(crate) browser_fills: crate::agents::browser_fill::PendingFills,
    pub biometric: Biometric,
    pub favicons: Favicons,
    pub p2p: P2pRuntime,
    pub(crate) extension_diagnostics: ExtensionDiagnostics,
}

impl std::fmt::Debug for Session {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Session")
            .field("vault_path", &self.vault_path)
            .finish_non_exhaustive()
    }
}

impl Session {
    /// OS credential store where available, else owner-only files in `key_dir`.
    pub fn new(
        vault_path: PathBuf,
        data_dir: PathBuf,
        key_dir: PathBuf,
        prefs_path: PathBuf,
        biometric: Box<dyn HardwareKeyStore>,
    ) -> Self {
        let os = if cfg!(feature = "e2e") {
            None
        } else {
            OsKeyring::for_profile(&data_dir).ok()
        };
        let key_store: Box<dyn SecretKeyStore + Send + Sync> = match os {
            Some(os) => Box::new(os),
            None => Box::new(FileSecretKeyStore::new(key_dir)),
        };
        let mut session = Self::with_key_store(vault_path, key_store);
        session.data_dir = data_dir;
        session.prefs = PrefsFile::load(Some(prefs_path));
        session.biometric = Biometric::new(biometric);
        crate::commands::biometric::migrate_prefs(&session);
        session
    }

    pub fn with_key_store(
        vault_path: PathBuf,
        key_store: Box<dyn SecretKeyStore + Send + Sync>,
    ) -> Self {
        let data_dir = vault_path
            .parent()
            .map_or_else(|| PathBuf::from("."), PathBuf::from);
        Self {
            vault_path,
            data_dir,
            key_store,
            clipboard: SecureClipboard::default(),
            account: Mutex::new(None),
            #[cfg(desktop)]
            locked_indexes: Mutex::new(None),
            settings: Mutex::new(Settings::default()),
            activity: Mutex::new(ActivityClock::now()),
            generation: AtomicU64::new(0),
            services: Mutex::new(()),
            import: Mutex::new(PendingImport::default()),
            code: Arc::default(),
            #[cfg(any(target_os = "ios", test))]
            setup_epoch: AtomicU64::default(),
            clear_native_pending: None,
            prefs: PrefsFile::load(None),
            sync: SyncRuntime::default(),
            guard: SecretGuard::default(),
            agent_grants: crate::agents::Grants::default(),
            browser_fills: crate::agents::browser_fill::PendingFills::default(),
            biometric: Biometric::new(Box::new(NoStore)),
            favicons: Favicons::default(),
            p2p: P2pRuntime::default(),
            extension_diagnostics: ExtensionDiagnostics::default(),
        }
    }

    pub fn is_unlocked(&self) -> bool {
        self.slot().is_some()
    }

    /// Runs `f` on the unlocked account; [`ErrorCode::Locked`] otherwise.
    pub fn with_account<T>(
        &self,
        f: impl FnOnce(&mut Account) -> CommandResult<T>,
    ) -> CommandResult<T> {
        let mut slot = self.slot();
        let account = slot.as_mut().ok_or(CommandError::from(ErrorCode::Locked))?;
        if account.travel != rs_pass_vault::travel::hidden(&self.data_dir)? {
            return Err(ErrorCode::Locked.into());
        }
        f(account)
    }

    /// Runs `f` on the personal vault (account settings, defaults).
    pub fn with_vault<T>(
        &self,
        f: impl FnOnce(&mut Vault) -> CommandResult<T>,
    ) -> CommandResult<T> {
        self.with_account(|a| {
            let personal = a.personal();
            personal.check_travel()?;
            f(personal)
        })
    }

    /// Runs `f` on vault `id`; [`ErrorCode::NotFound`] if the account has no such vault.
    pub fn with_vault_id<T>(
        &self,
        id: VaultId,
        f: impl FnOnce(&mut Vault) -> CommandResult<T>,
    ) -> CommandResult<T> {
        self.with_account(|a| f(a.vault(id).ok_or(ErrorCode::NotFound)?))
    }

    /// Runs `f` on the vault holding `item`; [`ErrorCode::NotFound`] if none does.
    pub fn with_item_vault<T>(
        &self,
        item: ItemId,
        f: impl FnOnce(&mut Vault) -> CommandResult<T>,
    ) -> CommandResult<T> {
        self.with_account(|a| f(a.holding(item).ok_or(ErrorCode::NotFound)?))
    }

    /// Master password re-entry while unlocked (export, guard reset). Uses the device-stored
    /// Secret Key; costs one Argon2id run (the KEK check only, no records read).
    pub fn verify_password(&self, password: &secrecy::SecretString) -> CommandResult<()> {
        let generation = self.generation();
        if !self.is_unlocked() {
            return Err(ErrorCode::Locked.into());
        }
        self.key_store
            .unlock_stored(&self.vault_path, password)?
            .ok_or(ErrorCode::SecretKeyRequired)?;
        self.ensure_generation(generation)
    }

    pub(crate) fn ensure_generation(&self, generation: u64) -> CommandResult<()> {
        if self.generation() != generation {
            return Err(ErrorCode::Locked.into());
        }
        Ok(())
    }

    pub(crate) fn check_unlock(&self, generation: u64) -> CommandResult<()> {
        if self.is_unlocked() {
            return Err(ErrorCode::AlreadyInitialized.into());
        }
        self.ensure_generation(generation)
    }

    /// A concurrent lock invalidates even a successful key read. The empty slot and
    /// generation must still match when committing the unlock and its policy changes.
    pub(crate) fn finish_unlock(
        &self,
        generation: u64,
        account: Account,
        accepted: impl FnOnce(),
    ) -> CommandResult<()> {
        self.initialize_account(|| {
            self.ensure_generation(generation)?;
            accepted();
            Ok((account, ()))
        })
    }

    /// Serialize the final generation check and announcement with service teardown.
    pub(crate) fn start_unlocked(
        &self,
        generation: u64,
        start: impl FnOnce(),
    ) -> CommandResult<()> {
        let _services = self.services.lock().unwrap_or_else(PoisonError::into_inner);
        self.ensure_generation(generation)?;
        start();
        Ok(())
    }

    pub fn open(&self, account: Account) {
        self.set_open(&mut self.slot(), account);
    }

    /// First-run installation holds the account lock across validation, file creation and unlock.
    pub(crate) fn initialize_account<T>(
        &self,
        make: impl FnOnce() -> CommandResult<(Account, T)>,
    ) -> CommandResult<T> {
        let mut slot = self.slot();
        if slot.is_some() {
            return Err(ErrorCode::AlreadyInitialized.into());
        }
        let (account, result) = make()?;
        self.set_open(&mut slot, account);
        Ok(result)
    }

    fn set_open(&self, slot: &mut Option<Account>, mut account: Account) {
        if let Ok(hidden) = rs_pass_vault::travel::hidden(&self.data_dir) {
            account.set_travel(hidden);
        }
        if let Ok(settings) = account.personal().settings() {
            *self.settings.lock().unwrap_or_else(PoisonError::into_inner) = settings;
        }
        #[cfg(desktop)]
        self.clear_locked_indexes();
        *slot = Some(account);
        self.generation.fetch_add(1, Ordering::SeqCst);
        self.touch();
    }

    /// Changes with every unlock and lock; compare under [`Self::with_account`].
    pub fn generation(&self) -> u64 {
        self.generation.load(Ordering::SeqCst)
    }

    pub(crate) fn travel_changed(&self) -> bool {
        self.slot().as_ref().is_some_and(|account| {
            rs_pass_vault::travel::hidden(&self.data_dir).map_or(true, |ids| account.travel != ids)
        })
    }

    /// Reset must exclude a concurrent unlock, including one that already read the old file.
    pub(crate) fn reset_locked<T>(
        &self,
        reset: impl FnOnce() -> CommandResult<T>,
    ) -> CommandResult<T> {
        // Setup confirmation takes the code before the account. Use the same lock order here.
        let mut code = self.pending_code();
        let slot = self.slot();
        if slot.is_some() {
            return Err(ErrorCode::InvalidInput.into());
        }
        self.discard_profile(&mut code)?;
        reset()
    }

    fn discard_profile(&self, code: &mut Option<PendingCode>) -> CommandResult<()> {
        if let Some(clear) = &self.clear_native_pending {
            clear()?;
        }
        #[cfg(any(target_os = "ios", test))]
        self.setup_epoch.fetch_add(1, Ordering::SeqCst);
        self.generation.fetch_add(1, Ordering::SeqCst);
        #[cfg(desktop)]
        self.clear_locked_indexes();
        *code = None;
        *self.pending_import() = PendingImport::default();
        Ok(())
    }

    /// Detach the account for rekey or rejoin. No pending action may cross this boundary.
    pub fn take_account(&self) -> Option<Account> {
        let _services = self.services.lock().unwrap_or_else(PoisonError::into_inner);
        let account = {
            let mut code = self.pending_code();
            let mut slot = self.slot();
            slot.as_ref()?;
            if self.discard_profile(&mut code).is_err() {
                tracing::warn!("could not clear pending account actions");
                return None;
            }
            slot.take()
        };
        self.clear_services();
        account
    }

    fn clear_services(&self) {
        self.clipboard.clear_own();
        self.sync.reset();
        self.guard.reset();
        self.favicons.clear();
        self.p2p.reset();
    }

    /// Drops the vaults and KEK (zeroized) and our clipboard value. Returns whether it was unlocked.
    pub fn lock(&self) -> bool {
        let _services = self.services.lock().unwrap_or_else(PoisonError::into_inner);
        let was_unlocked = {
            let mut code = self.pending_code();
            let mut slot = self.slot();
            #[cfg(desktop)]
            if let Some(account) = slot.as_ref() {
                let indexes = if self.prefs.get().suggest_locked_off {
                    None
                } else {
                    // Failure must still lock, without leaving an older metadata view usable.
                    locked::LockedIndexes::capture(account, &self.vault_path, &self.data_dir)
                        .map_err(|error| {
                            tracing::warn!(code = ?error.code, "locked index access unavailable");
                        })
                        .ok()
                };
                *self
                    .locked_indexes
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner) = indexes;
            }
            self.generation.fetch_add(1, Ordering::SeqCst);
            *self.pending_import() = PendingImport::default();
            code.take_if(|c| c.shown);
            slot.take().is_some()
        };
        self.clear_services();
        was_unlocked
    }

    pub fn settings(&self) -> Settings {
        *self.settings.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Signature-checked index tiers only; no KEK or secret-tier keys survive desktop lock.
    pub(crate) fn with_locked_indexes<T>(
        &self,
        f: impl FnOnce(&[rs_pass_vault::LockedVault]) -> CommandResult<T>,
    ) -> CommandResult<T> {
        let slot = self.slot();
        if slot.is_some() || self.prefs.get().suggest_locked_off {
            return f(&[]);
        }
        #[cfg(desktop)]
        {
            let indexes = self
                .locked_indexes
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            let vaults = indexes
                .as_ref()
                .map(|i| i.open(&self.data_dir))
                .transpose()?;
            f(vaults.as_deref().unwrap_or_default())
        }
        #[cfg(mobile)]
        f(&[])
    }

    #[cfg(desktop)]
    pub(crate) fn clear_locked_indexes(&self) {
        self.locked_indexes
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
    }

    pub fn remember_settings(&self, settings: Settings) {
        *self.settings.lock().unwrap_or_else(PoisonError::into_inner) = settings;
    }

    pub fn touch(&self) {
        *self.activity.lock().unwrap_or_else(PoisonError::into_inner) = ActivityClock::now();
    }

    pub fn since_activity(&self) -> Duration {
        let last = self.activity.lock().unwrap_or_else(PoisonError::into_inner);
        #[cfg(desktop)]
        {
            last.elapsed()
        }
        // Mobile suspension can stop the monotonic clock. Fail closed on clock rollback.
        #[cfg(mobile)]
        last.elapsed().unwrap_or(Duration::MAX)
    }

    pub fn pending_import(&self) -> MutexGuard<'_, PendingImport> {
        self.import.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn slot(&self) -> MutexGuard<'_, Option<Account>> {
        self.account.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

#[cfg(test)]
mod pending_tests;
