#[cfg(not(target_os = "ios"))]
use rs_pass_diagnostics::Cause;
use rs_pass_diagnostics::Step;
use serde::Serialize;
use specta::Type;
use tauri::AppHandle;

use super::{ImportFile, ImportWarning};
#[cfg(not(target_os = "ios"))]
use crate::error::{CommandError, ErrorCode};
use crate::error::{CommandResult, command};

#[derive(Debug, Clone, Serialize, Type, tauri_specta::Event)]
pub struct CredentialExchangeReceived;

#[derive(Debug, Serialize, Type)]
pub struct CredentialExchangeResult {
    pub passkeys: u32,
    pub warnings: Vec<ImportWarning>,
}

/// `null` when the OS cannot exchange credentials, otherwise whether a transfer awaits review.
#[tauri::command]
#[specta::specta]
pub async fn credential_exchange_status(app: AppHandle) -> CommandResult<Option<bool>> {
    command(Step::Import, platform_status(app)).await
}

/// Claim an OS transfer as the pending CXF import. The user still previews and confirms it.
#[tauri::command]
#[specta::specta]
pub async fn credential_exchange_receive(app: AppHandle) -> CommandResult<Option<ImportFile>> {
    #[cfg(target_os = "ios")]
    let receive = ios::receive(app);
    #[cfg(not(target_os = "ios"))]
    let receive = unavailable(app);
    command(Step::Import, receive).await
}

/// Re-authenticate, choose a destination with the system, and send passkeys from the selected
/// login or all active logins in the chosen vault. `null` means the picker was dismissed.
#[tauri::command]
#[specta::specta]
pub async fn credential_exchange_send(
    app: AppHandle,
    master_password: String,
    vault: String,
    item: Option<String>,
) -> CommandResult<Option<CredentialExchangeResult>> {
    let master = secrecy::SecretString::from(master_password);
    #[cfg(target_os = "ios")]
    let send = ios::send(app, master, vault, item);
    #[cfg(not(target_os = "ios"))]
    let send = unavailable((app, master, vault, item));
    command(Step::Export, send).await
}

#[cfg(not(target_os = "ios"))]
async fn unavailable<T: Send>(args: impl Send) -> CommandResult<T> {
    std::future::ready({
        drop(args);
        Err(CommandError::with_cause(
            ErrorCode::NotFound,
            Cause::named("CXP", "UNAVAILABLE"),
        ))
    })
    .await
}

async fn platform_status(app: AppHandle) -> CommandResult<Option<bool>> {
    #[cfg(target_os = "ios")]
    return ios::status(app).await;
    #[cfg(not(target_os = "ios"))]
    std::future::ready({
        drop(app);
        Ok(None)
    })
    .await
}

#[cfg(any(test, target_os = "ios"))]
pub(crate) mod ios;
