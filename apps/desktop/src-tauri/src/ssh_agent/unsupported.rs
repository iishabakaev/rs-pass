//! Mobile: no SSH agent (`docs/product/mobile.md` § Not on mobile); `ssh-agent-lib` and the peer
//! lookup (`sysinfo`, `proc_pidinfo`: no public API on iOS) are desktop-only.

use tauri::AppHandle;

use crate::commands::ssh_agent::SshAgentStatus;

/// # Errors
/// Always: not available on this platform.
pub fn start(_: &AppHandle) -> std::io::Result<()> {
    Err(std::io::ErrorKind::Unsupported.into())
}

pub fn stop(_: &AppHandle) {}

pub fn refresh_keys(_: &AppHandle) {}

pub fn status(_: &AppHandle) -> SshAgentStatus {
    SshAgentStatus {
        enabled: false,
        verification_available: false,
        verification_required: false,
        socket: String::new(),
        env_line: None,
        keys: Vec::new(),
    }
}

pub(crate) fn set_verification(
    _: &AppHandle,
    _: &crate::state::Session,
    _: bool,
    _: &secrecy::SecretString,
) -> crate::error::CommandResult<()> {
    Err(crate::error::ErrorCode::BiometricUnavailable.into())
}
