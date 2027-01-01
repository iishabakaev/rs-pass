//! Settings → SSH agent (`docs/product/ssh.md` § Desktop app).

use rs_pass_diagnostics::Step;
use serde::Serialize;
use specta::Type;
use tauri::AppHandle;
use tauri_specta::Event;

use super::blocking;
use crate::error::{CommandResult, ErrorCode, command};

#[derive(Debug, Serialize, Type)]
pub struct SshAgentStatus {
    pub enabled: bool,
    pub verification_required: bool,
    pub verification_available: bool,
    /// Socket path, or pipe name on Windows.
    pub socket: String,
    /// `export SSH_AUTH_SOCK=...` for shells; `None` on Windows (fixed pipe).
    pub env_line: Option<String>,
    /// Keys served: from the vault while unlocked, the last known list while locked.
    pub keys: Vec<SshAgentKey>,
}

#[derive(Debug, Serialize, Type)]
pub struct SshAgentKey {
    pub title: String,
    pub fingerprint: String,
    pub hosts: Vec<String>,
}

/// A signature waits for unlock (`waiting`), or stopped waiting (unlocked or timed out).
#[derive(Debug, Clone, Serialize, Type, Event)]
#[tauri_specta(event_name = "ssh-agent://unlock")]
pub struct SshAgentUnlock {
    pub key_title: String,
    pub waiting: bool,
}

#[tauri::command]
#[specta::specta]
pub async fn ssh_agent_status(app: AppHandle) -> CommandResult<SshAgentStatus> {
    command(Step::SshAgent, async {
        let handle = app.clone();
        blocking(app, move |_| Ok(crate::ssh_agent::status(&handle))).await
    })
    .await
}

/// Device-local setting; on = listen now and at every start.
#[tauri::command]
#[specta::specta]
pub async fn ssh_agent_set_enabled(app: AppHandle, enabled: bool) -> CommandResult<SshAgentStatus> {
    command(Step::SshAgent, async {
        let handle = app.clone();
        blocking(app, move |s| {
            if enabled {
                crate::ssh_agent::start(&handle).map_err(|_| ErrorCode::SshAgentUnavailable)?;
            } else {
                crate::ssh_agent::stop(&handle);
            }
            if let Err(e) = s.prefs.update(|p| p.ssh_agent_enabled = enabled) {
                if enabled {
                    crate::ssh_agent::stop(&handle);
                }
                return Err(e);
            }
            Ok(crate::ssh_agent::status(&handle))
        })
        .await
    })
    .await
}

/// Require fresh OS verification for each signature on this desktop.
#[tauri::command]
#[specta::specta]
pub async fn ssh_agent_set_verification(
    app: AppHandle,
    required: bool,
    password: String,
) -> CommandResult<SshAgentStatus> {
    command(Step::SshAgent, async {
        let password = secrecy::SecretString::from(password);
        let handle = app.clone();
        blocking(app, move |s| {
            crate::ssh_agent::set_verification(&handle, s, required, &password)?;
            Ok(crate::ssh_agent::status(&handle))
        })
        .await
    })
    .await
}
