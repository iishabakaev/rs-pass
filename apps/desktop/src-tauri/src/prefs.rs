//! Device-local desktop preferences (not synced, not in the vault): `desktop.json`.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::{Mutex, PoisonError};

use serde::{Deserialize, Serialize};

use crate::error::{CommandResult, internal};

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "independent device toggles in a JSON file"
)]
pub struct Prefs {
    /// Opt-in online breach check (`docs/product/health.md`). Off by default.
    #[serde(default)]
    pub breach_check_enabled: bool,
    /// Browser extensions approved in the pairing dialog (`docs/tech/browser-extension.md`).
    #[serde(default)]
    pub extension_origins: Vec<PairedExtension>,
    /// Website icons fetched from each login's own site (`docs/tech/favicons.md`). Off by
    /// default.
    #[serde(default)]
    pub favicons_enabled: bool,
    /// Desktop SSH agent (`docs/product/ssh.md`). Off by default.
    #[serde(default)]
    pub ssh_agent_enabled: bool,
    /// Require fresh OS verification for every SSH signature on this device.
    #[serde(default)]
    pub ssh_signature_verification: bool,
    /// Older apps' biometric policy, read once to move it to `rs_pass_vault::UnlockPolicy`
    /// (`commands::biometric::migrate_prefs`); never written again.
    #[serde(default, skip_serializing)]
    pub biometric_unlock: BTreeMap<String, i64>,
    #[serde(default, skip_serializing)]
    pub biometric_password_at: BTreeMap<String, i64>,
    #[serde(default, skip_serializing)]
    pub biometric_failures: BTreeMap<String, u32>,
    #[serde(default, skip_serializing)]
    pub password_reminder_days: u32,
    /// Locked suggestions turned off (mobile autofill and desktop browser extension). On by
    /// default.
    #[serde(default)]
    pub suggest_locked_off: bool,
    /// Generator choices of the app, for the browser extension's `generate`.
    #[serde(default)]
    pub generator: crate::commands::generator::GeneratorDefaults,
    /// Quick Access shortcut (`commands::items::quick`): `None` = default, `""` = off.
    #[serde(default)]
    pub quick_shortcut: Option<String>,
    /// Settings → AI agents (`docs/product/ai-agents.md`).
    #[serde(default)]
    pub ai_agents: crate::agents::AgentPrefs,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PairedExtension {
    pub origin: String,
    pub browser: String,
    /// Unix ms.
    pub paired_at: i64,
    /// [`rs_pass_bridge::PairToken::hash`] of this installation's token. Empty in entries from
    /// before tokens: those are ignored and the extension pairs again.
    #[serde(default)]
    pub token_hash: String,
}

impl PairedExtension {
    pub fn is_valid(&self) -> bool {
        !self.token_hash.is_empty()
    }
}

#[derive(Debug)]
pub struct PrefsFile {
    /// `None` keeps preferences in memory only (tests).
    path: Option<PathBuf>,
    value: Mutex<Prefs>,
}

impl PrefsFile {
    /// Missing or unreadable file = defaults.
    pub fn load(path: Option<PathBuf>) -> Self {
        let value = path
            .as_ref()
            .and_then(|p| std::fs::read(p).ok())
            .and_then(|bytes| serde_json::from_slice(&bytes).ok())
            .unwrap_or_default();
        Self {
            path,
            value: Mutex::new(value),
        }
    }

    pub fn get(&self) -> Prefs {
        self.value
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// Read-modify-write under one lock; memory changes only if the file write succeeds.
    pub fn update(&self, f: impl FnOnce(&mut Prefs)) -> CommandResult<()> {
        let mut current = self.value.lock().unwrap_or_else(PoisonError::into_inner);
        let mut next = current.clone();
        f(&mut next);
        self.persist(&next)?;
        *current = next;
        Ok(())
    }

    fn persist(&self, prefs: &Prefs) -> CommandResult<()> {
        let Some(path) = &self.path else {
            return Ok(());
        };
        let json = serde_json::to_vec_pretty(prefs).map_err(|e| internal(&e))?;
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir).map_err(|e| internal(&e))?;
        }
        let tmp = path.with_extension("json.tmp");
        std::fs::write(&tmp, json).map_err(|e| internal(&e))?;
        std::fs::rename(&tmp, path).map_err(|e| internal(&e))
    }
}
