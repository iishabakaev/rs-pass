//! Settings → AI agents (`docs/product/ai-agents.md`): device switch, vault allow-list,
//! approval length, use log.

use rs_pass_diagnostics::Step;

use serde::Serialize;
use specta::Type;
use tauri::AppHandle;

use super::blocking;
use crate::agents::{AgentPrefs, MINUTE_CHOICES, log};
use crate::error::{CommandResult, ErrorCode, command, internal};
use crate::item_view::iso;
use crate::state::Session;

#[derive(Debug, Serialize, Type)]
pub struct AgentSettings {
    pub enabled: bool,
    /// Vault ids agents may use.
    pub vaults: Vec<String>,
    pub approval_minutes: u32,
    pub minute_choices: Vec<u32>,
    /// The app could not open the local socket `rs-pass mcp` connects to.
    pub bridge_failed: bool,
}

#[derive(Debug, Serialize, Type)]
pub struct AgentLogEntry {
    pub at: String,
    pub agent: String,
    pub tool: String,
    /// Resolved on this device while unlocked; `None` for a deleted item or while locked.
    pub item_title: Option<String>,
    pub vault_name: Option<String>,
    pub allowed: bool,
}

#[tauri::command]
#[specta::specta]
pub async fn agents_settings(app: AppHandle) -> CommandResult<AgentSettings> {
    command(Step::Mcp, async {
        blocking(app, |s| Ok(settings(s))).await
    })
    .await
}

/// No secret moves by changing this: every use still asks in a native dialog.
#[tauri::command]
#[specta::specta]
pub async fn agents_set(
    app: AppHandle,
    enabled: bool,
    vaults: Vec<String>,
    approval_minutes: u32,
) -> CommandResult<AgentSettings> {
    command(Step::Mcp, async {
        blocking(app, move |s| {
            if !MINUTE_CHOICES.contains(&approval_minutes)
                || vaults
                    .iter()
                    .any(|v| v.parse::<rs_pass_model::VaultId>().is_err())
            {
                return Err(ErrorCode::InvalidInput.into());
            }
            s.prefs.update(|p| {
                p.ai_agents = AgentPrefs {
                    enabled,
                    vaults,
                    approval_minutes,
                };
            })?;
            Ok(settings(s))
        })
        .await
    })
    .await
}

/// Newest first.
#[tauri::command]
#[specta::specta]
pub async fn agents_log(app: AppHandle) -> CommandResult<Vec<AgentLogEntry>> {
    command(Step::Mcp, async {
        blocking(app, |s| Ok(log_view(s))).await
    })
    .await
}

#[tauri::command]
#[specta::specta]
pub async fn agents_log_clear(app: AppHandle) -> CommandResult<()> {
    command(Step::Mcp, async {
        blocking(app, |s| log::clear(&s.data_dir).map_err(|e| internal(&e))).await
    })
    .await
}

fn settings(s: &Session) -> AgentSettings {
    let prefs = s.prefs.get().ai_agents;
    AgentSettings {
        enabled: prefs.enabled,
        approval_minutes: prefs.minutes(),
        vaults: prefs.vaults,
        minute_choices: MINUTE_CHOICES.to_vec(),
        bridge_failed: crate::bridge::failed(),
    }
}

fn log_view(s: &Session) -> Vec<AgentLogEntry> {
    let entries = log::read(&s.data_dir);
    let names = s
        .with_account(|a| {
            Ok(a.vaults()
                .iter()
                .map(|v| (v.id().to_string(), v.name().unwrap_or_default()))
                .collect::<Vec<_>>())
        })
        .unwrap_or_default();
    entries
        .into_iter()
        .rev()
        .map(|e| {
            let item_title = e
                .item
                .as_deref()
                .and_then(|id| id.parse().ok())
                .and_then(|id| {
                    s.with_item_vault(id, |v| Ok(v.tier(id).map(|t| t.title.clone())))
                        .ok()
                        .flatten()
                });
            let vault_name = e
                .vault
                .as_deref()
                .and_then(|id| names.iter().find(|(v, _)| v == id))
                .map(|(_, name)| name.clone());
            AgentLogEntry {
                at: iso(rs_pass_model::Timestamp(e.at_ms)),
                agent: e.agent,
                tool: e.tool,
                item_title,
                vault_name,
                allowed: e.allowed,
            }
        })
        .collect()
}
