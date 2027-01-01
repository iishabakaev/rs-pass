//! Settings → Security → biometric unlock, and unlock with it (`docs/product/desktop.md`
//! § Biometric unlock).

use rs_pass_diagnostics::Step;
use rs_pass_model::VaultId;
use rs_pass_vault::Vault;
use secrecy::SecretString;
use serde::Serialize;
use specta::Type;
use tauri::AppHandle;

use super::blocking;
use rs_pass_vault::{REMINDER_DAYS, UnlockPolicy};

use crate::biometric::{Availability, Method, StoreError, StoreFailure};
use crate::error::{CommandResult, ErrorCode, command};
use crate::state::Session;

#[derive(Debug, Serialize, Type)]
pub struct BiometricStatus {
    pub availability: Availability,
    /// `None` where the platform has no biometric store.
    pub method: Option<Method>,
    /// On for this vault on this device.
    pub enabled: bool,
    /// Unlock screen may offer it now; else the master password is required.
    pub allowed_now: bool,
    /// "Ask for master password periodically", device-wide: days, 0 = off.
    pub password_reminder_days: u32,
}

#[tauri::command]
#[specta::specta]
pub async fn biometric_status(app: AppHandle) -> CommandResult<BiometricStatus> {
    command(Step::Settings, async {
        blocking(app, |s| Ok(status(s))).await
    })
    .await
}

/// Needs the unlocked vault and its master password; stores the KEK behind Touch ID / Hello.
#[tauri::command]
#[specta::specta]
pub async fn biometric_enable(app: AppHandle, password: String) -> CommandResult<BiometricStatus> {
    command(Step::Settings, async {
        let password = SecretString::from(password);
        blocking(app, move |s| enable(s, &password)).await
    })
    .await
}

/// The step right after creating a vault: no password again, once, within
/// [`crate::biometric::OFFER_AFTER_CREATE`].
#[tauri::command]
#[specta::specta]
pub async fn biometric_enable_new_vault(app: AppHandle) -> CommandResult<BiometricStatus> {
    command(Step::Settings, async {
        blocking(app, enable_new_vault).await
    })
    .await
}

#[tauri::command]
#[specta::specta]
pub async fn biometric_disable(app: AppHandle) -> CommandResult<BiometricStatus> {
    command(Step::Settings, async {
        blocking(app, |s| {
            disable(s, Vault::peek_id(&s.vault_path)?);
            Ok(status(s))
        })
        .await
    })
    .await
}

/// `days`: one of [`REMINDER_DAYS`].
#[tauri::command]
#[specta::specta]
pub async fn biometric_set_password_reminder(
    app: AppHandle,
    days: u32,
) -> CommandResult<BiometricStatus> {
    command(Step::Settings, async {
        blocking(app, move |s| set_reminder(s, days)).await
    })
    .await
}

#[tauri::command]
#[specta::specta]
pub async fn biometric_unlock(app: AppHandle) -> CommandResult<()> {
    command(
        Step::Unlock,
        super::vault::unlock_from(app, unlock_at, crate::sync::after_unlock),
    )
    .await
}

fn now_ms() -> i64 {
    jiff::Timestamp::now().as_millisecond()
}

/// The policy state shared with the autofill extensions (`rs_pass_vault::UnlockPolicy`).
fn policy(s: &Session) -> UnlockPolicy {
    UnlockPolicy::new(&s.data_dir)
}

/// State writes are best effort where the unlock itself already happened.
fn record(s: &Session, change: impl FnOnce(&mut rs_pass_vault::PolicyState)) {
    if policy(s).update(change).is_err() {
        tracing::warn!("biometric unlock policy not saved");
    }
}

pub(crate) fn status(s: &Session) -> BiometricStatus {
    let availability = s.biometric.store.available();
    let id = Vault::peek_id(&s.vault_path).ok();
    let state = policy(s).read().unwrap_or_default();
    BiometricStatus {
        availability,
        method: s.biometric.store.method(),
        enabled: id.is_some_and(|id| state.enabled(id)),
        allowed_now: availability == Availability::Available
            && id.is_some_and(|id| state.allows(id, now_ms())),
        password_reminder_days: state.reminder_days,
    }
}

pub(crate) fn set_reminder(s: &Session, days: u32) -> CommandResult<BiometricStatus> {
    if !REMINDER_DAYS.contains(&days) {
        return Err(ErrorCode::InvalidInput.into());
    }
    policy(s).update(|p| p.reminder_days = days)?;
    Ok(status(s))
}

pub(crate) fn enable(s: &Session, password: &SecretString) -> CommandResult<BiometricStatus> {
    if !s.is_unlocked() {
        return Err(ErrorCode::Locked.into());
    }
    if s.biometric.store.available() != Availability::Available {
        return Err(ErrorCode::BiometricUnavailable.into());
    }
    let id = Vault::peek_id(&s.vault_path)?;
    let key = s.key_store.load(id)?.ok_or(ErrorCode::SecretKeyRequired)?;
    let kek = Vault::unlock_key(&s.vault_path, password, &key)?;
    turn_on(s, id, &kek)
}

pub(crate) fn enable_new_vault(s: &Session) -> CommandResult<BiometricStatus> {
    if s.biometric.store.available() != Availability::Available {
        return Err(ErrorCode::BiometricUnavailable.into());
    }
    let id = Vault::peek_id(&s.vault_path)?;
    if !s.biometric.take_offer(id) {
        return Err(ErrorCode::BiometricPasswordRequired.into());
    }
    let kek = s.with_vault_id(id, |v| {
        Ok(rs_pass_crypto::Kek::from_bytes(&v.kek().to_bytes()))
    })?;
    turn_on(s, id, &kek)
}

fn turn_on(s: &Session, id: VaultId, kek: &rs_pass_crypto::Kek) -> CommandResult<BiometricStatus> {
    s.biometric.store.store(id, kek).map_err(store_error)?;
    if let Err(e) = policy(s).update(|p| p.turn_on(id, now_ms())) {
        let _ = s.biometric.store.delete(id);
        return Err(e.into());
    }
    Ok(status(s))
}

/// Best effort on the OS item: the policy state is what turns the feature off.
pub(crate) fn disable(s: &Session, vault: VaultId) {
    if s.biometric.store.delete(vault).is_err() {
        tracing::warn!("biometric item not removed");
    }
    record(s, |p| p.turn_off(vault));
}

#[cfg(test)]
fn unlock(s: &Session) -> CommandResult<()> {
    unlock_at(s, s.generation())
}

pub(super) fn unlock_at(s: &Session, generation: u64) -> CommandResult<()> {
    s.ensure_generation(generation)?;
    let id = Vault::peek_id(&s.vault_path)?;
    let state = policy(s).read()?;
    if !state.enabled(id) {
        return Err(ErrorCode::BiometricUnavailable.into());
    }
    if !state.allows(id, now_ms()) {
        return Err(ErrorCode::BiometricPasswordRequired.into());
    }
    s.check_unlock(generation)?;
    let loaded = s.biometric.store.load(id);
    s.ensure_generation(generation)?;
    let kek = loaded.map_err(|e| {
        match e.kind {
            StoreError::Invalidated => disable(s, id),
            StoreError::NotRecognized => record(s, |p| p.failed(id)),
            StoreError::Cancelled | StoreError::Failed | StoreError::NeedsSignedApp => {}
        }
        store_error(e)
    })?;
    let account = match super::vault::open_with_key(s, &kek) {
        // The vault no longer opens with this KEK: not the vault the item was made for.
        Err(rs_pass_vault::Error::Unlock) => {
            s.ensure_generation(generation)?;
            disable(s, id);
            return Err(ErrorCode::BiometricInvalidated.into());
        }
        other => other?,
    };
    s.finish_unlock(generation, account, || {
        record(s, |p| p.unlocked(id, false, now_ms()));
    })
}

/// After any master-password unlock: restarts the 14 days, the reminder and the failure count.
pub(crate) fn password_unlocked(s: &Session, vault: VaultId) {
    record(s, |p| p.unlocked(vault, true, now_ms()));
}

/// Older apps kept the policy in `desktop.json`; moved once into the shared state file.
pub(crate) fn migrate_prefs(s: &Session) {
    let prefs = s.prefs.get();
    let policy = policy(s);
    if policy.exists() || prefs.biometric_unlock.is_empty() {
        return;
    }
    let moved = policy.update(|p| {
        p.reminder_days = prefs.password_reminder_days;
        for (id, &last) in &prefs.biometric_unlock {
            p.vaults.insert(
                id.clone(),
                rs_pass_vault::VaultPolicy {
                    last_unlock_ms: last,
                    last_password_ms: prefs.biometric_password_at.get(id).copied(),
                    failures: prefs.biometric_failures.get(id).copied().unwrap_or(0),
                },
            );
        }
    });
    if moved.is_err() {
        tracing::warn!("biometric unlock policy not migrated");
    }
}

fn store_error(error: StoreFailure) -> crate::error::CommandError {
    let code = match error.kind {
        StoreError::Cancelled => ErrorCode::BiometricCancelled,
        StoreError::Invalidated => ErrorCode::BiometricInvalidated,
        StoreError::NotRecognized | StoreError::Failed => ErrorCode::BiometricFailed,
        StoreError::NeedsSignedApp => ErrorCode::BiometricUnavailable,
    };
    error.cause.map_or_else(
        || code.into(),
        |cause| crate::error::CommandError::with_cause(code, cause),
    )
}

#[cfg(test)]
mod tests {
    use rs_pass_crypto::{Kek, SymmetricKey as _};
    use rs_pass_vault::FileSecretKeyStore;
    use secrecy::SecretString;

    use super::*;
    use crate::biometric::{Biometric, HardwareKeyStore as _, MemoryStore};
    use crate::commands::vault;

    const PASSWORD: &str = "correct horse battery";

    fn session(dir: &tempfile::TempDir, store: &MemoryStore) -> Session {
        let keys = Box::new(FileSecretKeyStore::new(dir.path().join("keys")));
        let mut s = Session::with_key_store(dir.path().join("vault.rspass"), keys);
        s.biometric = Biometric::new(Box::new(store.clone()));
        s
    }

    /// Unlocked vault with biometric unlock on, then locked.
    fn enabled(dir: &tempfile::TempDir, store: &MemoryStore) -> CommandResult<(Session, VaultId)> {
        let s = session(dir, store);
        let password = SecretString::from(PASSWORD);
        vault::create(&s, &password)?;
        enable(&s, &password)?;
        s.lock();
        let id = Vault::peek_id(&s.vault_path)?;
        Ok((s, id))
    }

    fn code<T: std::fmt::Debug>(result: CommandResult<T>) -> ErrorCode {
        result.unwrap_err().code
    }

    /// Another launch on the same data dir and OS store (the policy state is in the data dir).
    fn relaunch(dir: &tempfile::TempDir, store: &MemoryStore) -> Session {
        session(dir, store)
    }

    const DAY_MS: i64 = 24 * 60 * 60 * 1000;

    #[test]
    fn os_status_reaches_the_ui_without_changing_the_unlock_policy() -> CommandResult<()> {
        let dir = tempfile::tempdir().expect("tempdir");
        let store = MemoryStore::default();
        let (s, id) = enabled(&dir, &store)?;
        store.fail_next(StoreError::Failed.with_status("KC", -25308));
        let failed = crate::error::at(Step::Unlock, unlock(&s)).unwrap_err();
        assert_eq!(failed.code, ErrorCode::BiometricFailed);
        assert_eq!(failed.diagnostic.as_deref(), Some("DESK-UNLOCK-KC-25308"));
        assert_eq!(policy(&s).read()?.vaults[&id.to_string()].failures, 0);
        assert!(status(&s).allowed_now);

        store.fail_next(StoreError::NotRecognized.with_status("BIO", 7));
        let failed = crate::error::at(Step::Unlock, unlock(&s)).unwrap_err();
        assert_eq!(failed.diagnostic.as_deref(), Some("DESK-UNLOCK-BIO-7"));
        assert_eq!(policy(&s).read()?.vaults[&id.to_string()].failures, 1);

        store.fail_next(StoreError::Cancelled.with_status("HELLO", 6));
        let cancelled = crate::error::at(Step::Unlock, unlock(&s)).unwrap_err();
        assert_eq!(cancelled.code, ErrorCode::BiometricCancelled);
        assert!(cancelled.diagnostic.is_none());
        assert_eq!(policy(&s).read()?.vaults[&id.to_string()].failures, 1);
        Ok(())
    }

    /// Moves `vault`'s last unlock and last password unlock `days` back.
    fn age(s: &Session, vault: VaultId, unlock_days: i64, password_days: i64) -> CommandResult<()> {
        let now = now_ms();
        policy(s).update(|p| {
            let v = p.vaults.get_mut(&vault.to_string()).expect("on");
            v.last_unlock_ms = now - unlock_days * DAY_MS;
            v.last_password_ms = Some(now - password_days * DAY_MS);
        })?;
        Ok(())
    }

    #[test]
    fn any_unlock_keeps_it_going_and_14_unused_days_end_it() -> CommandResult<()> {
        let dir = tempfile::tempdir().expect("tempdir");
        let store = MemoryStore::default();
        let (s, id) = enabled(&dir, &store)?;
        age(&s, id, 13, 60)?;
        unlock(&s)?;
        s.lock();
        assert!(
            status(&s).allowed_now,
            "the biometric unlock restarted the 14 days"
        );

        age(&s, id, 14, 14)?;
        assert!(!status(&s).allowed_now);
        assert_eq!(code(unlock(&s)), ErrorCode::BiometricPasswordRequired);
        vault::unlock(&s, &SecretString::from(PASSWORD), None)?;
        s.lock();
        unlock(&s)
    }

    #[test]
    fn older_preferences_move_into_the_shared_state() -> CommandResult<()> {
        let dir = tempfile::tempdir().expect("tempdir");
        let store = MemoryStore::default();
        let s = session(&dir, &store);
        let id = VaultId::new_random();
        s.prefs.update(|p| {
            p.biometric_unlock.insert(id.to_string(), now_ms());
            p.biometric_password_at.insert(id.to_string(), now_ms());
            p.password_reminder_days = 30;
        })?;
        migrate_prefs(&s);
        let state = policy(&s).read()?;
        assert!(state.allows(id, now_ms()));
        assert_eq!(state.reminder_days, 30);
        Ok(())
    }

    #[test]
    fn the_optional_reminder_asks_for_the_password_after_its_days() -> CommandResult<()> {
        let dir = tempfile::tempdir().expect("tempdir");
        let store = MemoryStore::default();
        let (s, id) = enabled(&dir, &store)?;
        assert_eq!(status(&s).password_reminder_days, 0, "off by default");
        assert_eq!(code(set_reminder(&s, 5)), ErrorCode::InvalidInput);
        assert_eq!(set_reminder(&s, 7)?.password_reminder_days, 7);
        age(&s, id, 0, 6)?;
        assert!(status(&s).allowed_now);
        age(&s, id, 0, 7)?;
        assert_eq!(code(unlock(&s)), ErrorCode::BiometricPasswordRequired);
        vault::unlock(&s, &SecretString::from(PASSWORD), None)?;
        s.lock();
        unlock(&s)
    }

    #[test]
    fn biometric_unlock_works_from_the_first_unlock_after_launch() -> CommandResult<()> {
        let dir = tempfile::tempdir().expect("tempdir");
        let store = MemoryStore::default();
        let s = session(&dir, &store);
        let password = SecretString::from(PASSWORD);
        assert_eq!(code(enable(&s, &password)), ErrorCode::Locked);
        vault::create(&s, &password)?;
        let wrong = enable(&s, &SecretString::from("nope"));
        assert_eq!(code(wrong), ErrorCode::WrongPassword);
        assert!(enable(&s, &password)?.allowed_now);

        s.lock();
        unlock(&s)?;
        assert!(s.is_unlocked());

        let relaunched = relaunch(&dir, &store);
        assert!(status(&relaunched).allowed_now);
        unlock(&relaunched)
    }

    #[test]
    fn a_new_vault_turns_it_on_once_without_the_password() -> CommandResult<()> {
        let dir = tempfile::tempdir().expect("tempdir");
        let store = MemoryStore::default();
        let s = session(&dir, &store);
        vault::create(&s, &SecretString::from(PASSWORD))?;
        assert!(enable_new_vault(&s)?.enabled);
        disable(&s, Vault::peek_id(&s.vault_path)?);
        let again = enable_new_vault(&s);
        assert_eq!(code(again), ErrorCode::BiometricPasswordRequired);
        Ok(())
    }

    #[test]
    fn changed_biometrics_or_foreign_key_turn_biometric_unlock_off() -> CommandResult<()> {
        let dir = tempfile::tempdir().expect("tempdir");
        let store = MemoryStore::default();
        let (s, id) = enabled(&dir, &store)?;
        store.fail_next(StoreError::Cancelled);
        assert_eq!(code(unlock(&s)), ErrorCode::BiometricCancelled);
        assert!(status(&s).enabled);

        store.fail_next(StoreError::Invalidated);
        assert_eq!(code(unlock(&s)), ErrorCode::BiometricInvalidated);
        assert!(!status(&s).enabled);
        assert!(!store.contains(id));

        let other = tempfile::tempdir().expect("tempdir");
        let (s, id) = enabled(&other, &store)?;
        store.store(id, &Kek::generate()?).expect("store");
        assert_eq!(code(unlock(&s)), ErrorCode::BiometricInvalidated);
        assert!(!status(&s).enabled);
        Ok(())
    }

    #[test]
    fn failed_checks_require_the_password_across_launches() -> CommandResult<()> {
        let dir = tempfile::tempdir().expect("tempdir");
        let store = MemoryStore::default();
        let (s, id) = enabled(&dir, &store)?;
        // Other OS errors (e.g. the prompt was not allowed yet) are no failed checks.
        for _ in 0..rs_pass_vault::MAX_FAILURES {
            store.fail_next(StoreError::Failed);
            assert_eq!(code(unlock(&s)), ErrorCode::BiometricFailed);
        }
        store.fail_next(StoreError::NotRecognized);
        assert_eq!(code(unlock(&s)), ErrorCode::BiometricFailed);
        let s = relaunch(&dir, &store);
        for _ in 1..rs_pass_vault::MAX_FAILURES {
            store.fail_next(StoreError::NotRecognized);
            assert_eq!(code(unlock(&s)), ErrorCode::BiometricFailed);
        }
        assert_eq!(code(unlock(&s)), ErrorCode::BiometricPasswordRequired);
        assert!(status(&s).enabled);
        vault::unlock(&s, &SecretString::from(PASSWORD), None)?;
        s.lock();
        unlock(&s)?;

        disable(&s, id);
        assert!(!store.contains(id));
        assert_eq!(code(unlock(&s)), ErrorCode::BiometricUnavailable);
        Ok(())
    }
}
