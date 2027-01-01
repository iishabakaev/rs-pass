//! Biometric unlock (`docs/product/desktop.md` § Biometric unlock): the KEK kept by an OS
//! hardware-bound store that releases it only after Touch ID or Windows Hello
//! (`docs/tech/crypto.md` § Biometric unlock).

#[cfg(target_os = "macos")]
mod macos;
#[cfg(windows)]
mod windows;

use std::path::Path;
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, Instant};

use rs_pass_crypto::Kek;
use rs_pass_diagnostics::Cause;
use rs_pass_model::VaultId;
use serde::Serialize;
use specta::Type;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Type)]
#[serde(rename_all = "snake_case")]
pub enum Availability {
    Available,
    /// No biometric sensor, nothing enrolled, or no device passcode.
    #[cfg_attr(
        not(any(target_os = "macos", windows, mobile)),
        expect(dead_code, reason = "no store")
    )]
    NotSetUp,
    /// macOS build without the keychain entitlement (unsigned or ad-hoc signed).
    #[cfg_attr(
        not(target_os = "macos"),
        expect(dead_code, reason = "macOS keychain only")
    )]
    NeedsSignedApp,
    /// No hardware-bound store on this platform (Linux).
    Unsupported,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Type)]
#[serde(rename_all = "snake_case")]
pub enum Method {
    #[cfg_attr(
        not(any(target_os = "macos", test)),
        expect(dead_code, reason = "macOS only")
    )]
    TouchId,
    #[cfg_attr(not(windows), expect(dead_code, reason = "Windows only"))]
    WindowsHello,
    #[cfg_attr(not(target_os = "ios"), expect(dead_code, reason = "iOS only"))]
    FaceId,
    /// Android strong biometrics (fingerprint, face).
    #[cfg_attr(not(target_os = "android"), expect(dead_code, reason = "Android only"))]
    Biometrics,
}

/// Store outcomes that drive the unlock policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StoreError {
    /// The user dismissed the prompt.
    #[cfg_attr(
        not(any(target_os = "macos", windows, mobile, test)),
        expect(dead_code, reason = "no store")
    )]
    Cancelled,
    /// Item gone or unusable: biometry or Hello set changed, or removed outside the app.
    #[cfg_attr(
        not(any(target_os = "macos", windows, mobile, test)),
        expect(dead_code, reason = "no store")
    )]
    Invalidated,
    /// Biometry not recognized or locked out: a failed check of the unlock policy.
    #[cfg_attr(
        not(any(target_os = "macos", windows, mobile, test)),
        expect(dead_code, reason = "no store")
    )]
    NotRecognized,
    /// Another OS error (prompt not allowed, hardware, keychain); not a failed check.
    Failed,
    #[cfg_attr(
        not(target_os = "macos"),
        expect(dead_code, reason = "macOS keychain only")
    )]
    NeedsSignedApp,
}

/// A policy outcome with only the safe OS category and numeric status retained.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StoreFailure {
    pub kind: StoreError,
    pub cause: Option<Cause>,
}

#[cfg(any(target_os = "macos", windows, mobile, test))]
impl StoreError {
    #[must_use]
    pub fn with_status(self, source: &'static str, status: i32) -> StoreFailure {
        StoreFailure {
            kind: self,
            cause: Some(Cause::status(source, i64::from(status))),
        }
    }
}

impl From<StoreError> for StoreFailure {
    fn from(kind: StoreError) -> Self {
        Self { kind, cause: None }
    }
}

/// OS store holding one KEK per vault behind user verification.
pub trait HardwareKeyStore: Send + Sync {
    fn method(&self) -> Option<Method>;

    /// Never prompts.
    fn available(&self) -> Availability;

    /// Replaces any earlier item for `vault`.
    ///
    /// # Errors
    /// [`StoreFailure`]; nothing is stored on error.
    fn store(&self, vault: VaultId, kek: &Kek) -> Result<(), StoreFailure>;

    /// Prompts for Touch ID or Windows Hello.
    ///
    /// # Errors
    /// [`StoreFailure`].
    fn load(&self, vault: VaultId) -> Result<Kek, StoreFailure>;

    /// No error if absent.
    ///
    /// # Errors
    /// [`StoreError::Failed`].
    fn delete(&self, vault: VaultId) -> Result<(), StoreFailure>;
}

/// Platforms without a hardware-bound store.
#[derive(Debug)]
pub struct NoStore;

impl HardwareKeyStore for NoStore {
    fn method(&self) -> Option<Method> {
        None
    }

    fn available(&self) -> Availability {
        Availability::Unsupported
    }

    fn store(&self, _: VaultId, _: &Kek) -> Result<(), StoreFailure> {
        Err(StoreError::Failed.into())
    }

    fn load(&self, _: VaultId) -> Result<Kek, StoreFailure> {
        Err(StoreError::Failed.into())
    }

    fn delete(&self, _: VaultId) -> Result<(), StoreFailure> {
        Ok(())
    }
}

/// Keychain on macOS, Windows Hello (wrapped KEK files in `data_dir/biometric`), else none.
pub fn platform_store(data_dir: &Path) -> Box<dyn HardwareKeyStore> {
    #[cfg(target_os = "macos")]
    {
        let _ = data_dir;
        Box::new(macos::Keychain)
    }
    #[cfg(windows)]
    {
        Box::new(windows::Hello::new(data_dir.join("biometric")))
    }
    #[cfg(not(any(target_os = "macos", windows)))]
    {
        let _ = data_dir;
        Box::new(NoStore)
    }
}

/// Right after creating a vault the app may turn biometric unlock on without asking for the
/// master password again, this long and once.
pub const OFFER_AFTER_CREATE: Duration = Duration::from_mins(10);

/// Store plus the in-memory offer after vault creation; the policy state lives in
/// `rs_pass_vault::UnlockPolicy`, shared with the autofill extensions.
pub struct Biometric {
    pub store: Box<dyn HardwareKeyStore>,
    offer: Mutex<Option<(VaultId, Instant)>>,
}

impl std::fmt::Debug for Biometric {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Biometric").finish_non_exhaustive()
    }
}

impl Biometric {
    pub fn new(store: Box<dyn HardwareKeyStore>) -> Self {
        Self {
            store,
            offer: Mutex::new(None),
        }
    }

    /// `vault` was just created with a master password typed twice.
    pub fn offer(&self, vault: VaultId) {
        *self.offer.lock().unwrap_or_else(PoisonError::into_inner) = Some((vault, Instant::now()));
    }

    /// Uses up the offer; `true` if it was for `vault` and is still fresh.
    pub fn take_offer(&self, vault: VaultId) -> bool {
        self.offer
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take()
            .is_some_and(|(id, at)| id == vault && at.elapsed() < OFFER_AFTER_CREATE)
    }
}

/// In-memory store for tests; clones share state.
#[cfg(test)]
#[derive(Debug, Default, Clone)]
pub struct MemoryStore(std::sync::Arc<std::sync::Mutex<MemoryState>>);

#[cfg(test)]
#[derive(Debug, Default)]
struct MemoryState {
    keys: std::collections::HashMap<VaultId, zeroize::Zeroizing<[u8; 32]>>,
    next_load: Option<StoreFailure>,
}

#[cfg(test)]
impl MemoryStore {
    /// The next [`HardwareKeyStore::load`] fails with `error`.
    pub fn fail_next(&self, error: impl Into<StoreFailure>) {
        self.0.lock().expect("lock").next_load = Some(error.into());
    }

    pub fn contains(&self, vault: VaultId) -> bool {
        self.0.lock().expect("lock").keys.contains_key(&vault)
    }
}

#[cfg(test)]
impl HardwareKeyStore for MemoryStore {
    fn method(&self) -> Option<Method> {
        Some(Method::TouchId)
    }

    fn available(&self) -> Availability {
        Availability::Available
    }

    fn store(&self, vault: VaultId, kek: &Kek) -> Result<(), StoreFailure> {
        self.0
            .lock()
            .expect("lock")
            .keys
            .insert(vault, kek.to_bytes());
        Ok(())
    }

    fn load(&self, vault: VaultId) -> Result<Kek, StoreFailure> {
        let mut state = self.0.lock().expect("lock");
        if let Some(error) = state.next_load.take() {
            return Err(error);
        }
        state
            .keys
            .get(&vault)
            .map(Kek::from_bytes)
            .ok_or_else(|| StoreError::Invalidated.into())
    }

    fn delete(&self, vault: VaultId) -> Result<(), StoreFailure> {
        self.0.lock().expect("lock").keys.remove(&vault);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_offer_after_creation_is_used_once_and_only_for_that_vault() {
        let b = Biometric::new(Box::new(NoStore));
        let (vault, other) = (VaultId::new_random(), VaultId::new_random());
        assert!(!b.take_offer(vault));
        b.offer(vault);
        assert!(!b.take_offer(other));
        b.offer(vault);
        assert!(b.take_offer(vault));
        assert!(!b.take_offer(vault));
    }
}
