//! Locked suggestions (`docs/tech/crypto.md` § Mobile device keys): after unlock every vault's
//! index keys are sealed under the device suggest key for the autofill providers; on iOS the
//! keyboard suggestions (`ASCredentialIdentityStore`) are replaced too.

use std::sync::Mutex;
#[cfg(mobile)]
use std::sync::atomic::{AtomicBool, Ordering};

use rs_pass_crypto::SuggestKey;
#[cfg(mobile)]
use rs_pass_tauri_plugin::{Identity, MobileExt};
#[cfg(mobile)]
use tauri::AppHandle;
#[cfg(all(desktop, test))]
use tests::{AppHandle, IOS, Identity};

use crate::error::{CommandResult, internal};
use crate::state::Session;

// One OS replacement at a time. Many writes while it runs need one subsequent refresh.
static REFRESH: Mutex<()> = Mutex::new(());
#[cfg(mobile)]
static QUEUED: AtomicBool = AtomicBool::new(false);
#[cfg(mobile)]
const IOS: bool = cfg!(target_os = "ios");

/// [`refresh`] off the unlock path, best effort: the OS identity store may answer slowly.
#[cfg(mobile)]
pub fn refresh_later(app: &AppHandle) {
    if QUEUED.swap(true, Ordering::AcqRel) {
        return;
    }
    let app = app.clone();
    std::thread::spawn(move || {
        use tauri::Manager as _;
        let _guard = REFRESH
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        QUEUED.store(false, Ordering::Release);
        if let Err(e) = refresh_locked(&app, &app.state::<Session>()) {
            tracing::warn!("locked suggestions not refreshed: {e:?}");
        }
    });
}

/// After a reset: no suggestions of the old account (iOS keyboard), no suggest key.
pub fn forget(app: &AppHandle) {
    let _guard = REFRESH
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if let Err(e) = clear_os_suggestions(app) {
        tracing::warn!("suggestions of the reset account not cleared: {e:?}");
    }
}

fn clear_os_suggestions(app: &AppHandle) -> CommandResult<()> {
    let os = app.rs_pass();
    let deleted = os.suggest_key_delete().map_err(|e| internal(&e));
    if IOS {
        os.identities_clear().map_err(|e| internal(&e))?;
    }
    deleted
}

/// Seals (setting on, unlocked) or deletes (setting off) the locked indexes.
pub fn refresh(app: &AppHandle, s: &Session) -> CommandResult<()> {
    let _guard = REFRESH
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    refresh_locked(app, s)
}

fn refresh_locked(app: &AppHandle, s: &Session) -> CommandResult<()> {
    let os = app.rs_pass();
    if s.prefs.get().suggest_locked_off {
        let removed =
            rs_pass_vault::remove_all_locked_indexes(&s.data_dir).map_err(|e| internal(&e));
        return removed.and(clear_os_suggestions(app));
    }
    if !s.is_unlocked() {
        return Ok(());
    }
    let key = SuggestKey::from_bytes(&os.suggest_key().map_err(|e| internal(&e))?);
    s.with_account(|a| {
        let mut identities = Vec::new();
        for vault in a.vaults() {
            vault.store_locked_index(&s.data_dir, &key)?;
            if IOS {
                let id = vault.id();
                for entry in vault.quicktype_identities()? {
                    identities.push(Identity {
                        record: format!("{id}/{}", entry.item),
                        service: entry.service,
                        username: entry.username,
                        time_code: entry.time_code,
                        credential_id: entry.credential_id,
                        user_handle: entry.user_handle,
                    });
                }
            }
        }
        if IOS {
            os.identities_replace(&identities)
                .map_err(|e| internal(&e))?;
        }
        Ok(())
    })
}

#[cfg(all(desktop, test))]
mod tests;
