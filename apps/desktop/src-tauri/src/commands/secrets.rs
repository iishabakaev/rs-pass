//! Native dev-secret file transformations (`docs/product/dev-secrets.md` § Desktop files).

use serde::Deserialize;
use specta::Type;
use tauri::AppHandle;

use crate::error::CommandResult;

#[cfg(desktop)]
mod file;
#[cfg(desktop)]
mod ring;

#[derive(Debug, Clone, Copy, Deserialize, Type)]
#[serde(rename_all = "snake_case")]
pub enum SecretFileFormat {
    Json,
    Yaml,
    Toml,
    Env,
    Ini,
    Binary,
}

#[derive(Debug, Clone, Copy, Deserialize, Type)]
#[serde(rename_all = "snake_case")]
pub enum SecretFileAction {
    Encrypt,
    Decrypt,
    Rotate,
    ReplaceRecipients,
    ImportAnsible,
    Edit,
    ExecEnv,
    ExecFile,
    ExecFifo,
}

#[derive(Debug, Deserialize, Type)]
pub struct SecretFileEditor {
    pub program: String,
    pub args: Vec<String>,
}

#[derive(Debug, Deserialize, Type)]
pub struct SecretFileCommand {
    pub program: String,
    pub args: Vec<String>,
}

#[derive(Debug, Deserialize, Type)]
pub struct SecretFileOptions {
    pub format: Option<SecretFileFormat>,
    pub action: SecretFileAction,
    /// Public keys only, one per line. Used for encryption, rotation, editing or full recipient replacement.
    pub recipients: String,
    /// Read stored references. Valid only for decryption and command execution.
    pub resolve: bool,
    /// Permit explicit full-UUID references to other open local vaults of this account.
    /// Requires decryption or execution with reference resolution; older clients = false.
    #[serde(default)]
    pub cross_vault: bool,
    /// Exact executable and literal arguments, used only for external editing.
    #[serde(default)]
    pub editor: Option<SecretFileEditor>,
    /// Exact executable and literal arguments, used only for command execution.
    #[serde(default)]
    pub command: Option<SecretFileCommand>,
}

/// Paths and bytes stay in Rust. `false` means a picker or native approval was cancelled.
#[tauri::command]
#[specta::specta]
pub async fn secrets_transform(
    app: AppHandle,
    vault: String,
    options: SecretFileOptions,
) -> CommandResult<bool> {
    crate::error::command(rs_pass_diagnostics::Step::Secrets, async {
        #[cfg(desktop)]
        {
            let vault = crate::item_view::parse_vault_id(&vault)?;
            super::blocking(app.clone(), move |s| file::pick(&app, s, vault, &options)).await
        }
        #[cfg(mobile)]
        {
            let _ = (app, vault, options);
            Err(crate::error::ErrorCode::InvalidInput.into())
        }
    })
    .await
}
