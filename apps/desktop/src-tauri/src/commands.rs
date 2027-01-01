//! Tauri commands; one module per UI feature (`ui/src/features/<feature>`).

pub mod account;
pub mod agents;
pub mod autofill;
pub mod biometric;
pub mod browser_extension;
pub mod clipboard;
pub mod favicons;
pub mod generator;
pub mod hardware_key;
pub mod health;
pub mod items;
pub mod secrets;
pub mod settings;
pub mod sharing;
pub mod ssh_agent;
pub mod sync;
pub mod totp;
pub mod transfer;
pub mod vault;
pub mod vaults;

use tauri::{AppHandle, Manager, Runtime};

use crate::error::{CommandResult, internal};
use crate::state::Session;

/// Runs `f` off the async runtime: vault calls do Argon2 and SQLite I/O. Not user activity:
/// polling and refetches after a background sync come through here too (`vault_activity`).
async fn blocking<R, T, F>(app: AppHandle<R>, f: F) -> CommandResult<T>
where
    R: Runtime,
    T: Send + 'static,
    F: FnOnce(&Session) -> CommandResult<T> + Send + 'static,
{
    tauri::async_runtime::spawn_blocking(move || f(&app.state::<Session>()))
        .await
        .map_err(|e| internal(&e))?
}

#[cfg(test)]
pub(crate) mod tests;
