use rs_pass_diagnostics::{Cause, Step};
use rs_pass_vault::{Vault, yubikey};
use secrecy::SecretString;
use serde::Serialize;
use specta::Type;
use tauri::AppHandle;

use crate::error::{CommandError, CommandResult, ErrorCode, command};
use crate::state::Session;

use super::{biometric, blocking, vault};

#[derive(Debug, Serialize, Type)]
pub struct HardwareKeyStatus {
    slot: Option<u8>,
    stale: bool,
}

#[tauri::command]
#[specta::specta]
pub async fn hardware_key_status(app: AppHandle) -> CommandResult<HardwareKeyStatus> {
    command(Step::Settings, blocking(app, status)).await
}

#[tauri::command]
#[specta::specta]
pub async fn hardware_key_enroll(app: AppHandle, password: String, slot: u8) -> CommandResult<()> {
    let password = SecretString::from(password);
    command(
        Step::Settings,
        blocking(app, move |s| enroll(s, &password, slot)),
    )
    .await
}

#[tauri::command]
#[specta::specta]
pub async fn hardware_key_remove(app: AppHandle, password: String) -> CommandResult<()> {
    let password = SecretString::from(password);
    command(Step::Settings, blocking(app, move |s| remove(s, &password))).await
}

#[tauri::command]
#[specta::specta]
pub async fn hardware_key_unlock(app: AppHandle, password: String) -> CommandResult<()> {
    let password = SecretString::from(password);
    command(Step::Unlock, async {
        blocking(app.clone(), move |s| unlock(s, &password)).await?;
        crate::sync::after_unlock(&app);
        Ok(())
    })
    .await
}

fn store(s: &Session) -> CommandResult<yubikey::EnrollmentStore> {
    if !cfg!(desktop) {
        return Err(ErrorCode::HardwareKeyUnavailable.into());
    }
    Ok(yubikey::EnrollmentStore::new(&s.data_dir, &s.vault_path))
}

fn status(s: &Session) -> CommandResult<HardwareKeyStatus> {
    let status = store(s)?.status().map_err(map_error)?;
    Ok(HardwareKeyStatus {
        slot: match status {
            yubikey::Status::Ready(slot) => Some(slot),
            _ => None,
        },
        stale: status == yubikey::Status::Stale,
    })
}

fn enroll(s: &Session, password: &SecretString, slot: u8) -> CommandResult<()> {
    let store = store(s)?;
    let (id, generation) = s.with_vault(|v| Ok((v.id(), s.generation())))?;
    let key = s.key_store.load(id)?.ok_or(ErrorCode::SecretKeyRequired)?;
    let pending = store.prepare(slot, password, &key).map_err(map_error)?;
    s.with_vault(|vault| {
        if s.generation() != generation || vault.id() != id {
            return Err(ErrorCode::Locked.into());
        }
        pending.commit().map_err(map_error)
    })
}

fn remove(s: &Session, password: &SecretString) -> CommandResult<()> {
    let store = store(s)?;
    s.with_vault(|v| {
        let key = s
            .key_store
            .load(v.id())?
            .ok_or(ErrorCode::SecretKeyRequired)?;
        store.remove(password, &key).map_err(map_error)
    })
}

fn unlock(s: &Session, password: &SecretString) -> CommandResult<()> {
    let store = store(s)?;
    let generation = s.generation();
    if s.is_unlocked() {
        return Err(ErrorCode::AlreadyInitialized.into());
    }
    let (_, kek) = store.recover(password).map_err(map_error)?;
    let id = Vault::peek_id(&s.vault_path)?;
    let account = vault::open_with_key(s, &kek)?;
    s.initialize_account(|| {
        if s.generation() != generation {
            return Err(ErrorCode::Locked.into());
        }
        biometric::password_unlocked(s, id);
        Ok((account, ()))
    })
}

fn map_error(error: yubikey::Error) -> CommandError {
    use yubikey::Error as E;
    let code = match error {
        E::Vault(e) => return e.into(),
        E::Store(_) => return crate::error::internal(&error),
        E::Slot => return ErrorCode::InvalidInput.into(),
        E::Absent => ErrorCode::HardwareKeyUnavailable,
        E::Stale => ErrorCode::HardwareKeyStale,
        E::AlreadyEnrolled => ErrorCode::HardwareKeyAlreadyEnrolled,
        E::ManagerMissing => ErrorCode::HardwareKeyManagerMissing,
        E::Device => ErrorCode::HardwareKeyDevice,
        E::Unlock => ErrorCode::HardwareKeyUnlock,
    };
    CommandError::with_cause(code, Cause::new("YUBIKEY"))
}
