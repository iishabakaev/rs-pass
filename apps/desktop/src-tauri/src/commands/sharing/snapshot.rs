use std::time::Duration;

use rs_pass_diagnostics::Step;
use rs_pass_model::{ItemId, ShareId};
use rs_pass_vault::MemberKey;
use rs_pass_vault::sharing::{ShareLink, Summary};
use secrecy::{ExposeSecret, SecretString};
use serde::{Deserialize, Serialize};
use specta::Type;
use tauri::AppHandle;
use zeroize::Zeroizing;

use crate::commands::blocking;
use crate::error::{CommandResult, ErrorCode, command};
use crate::item_view::parse_vault_id;

#[derive(Debug, Deserialize, Type)]
pub struct SnapshotIssue {
    items: Vec<String>,
    expires_hours: u32,
    purpose: SnapshotPurpose,
}

#[derive(Debug, Deserialize, Type)]
#[serde(tag = "kind", rename_all = "snake_case")]
enum SnapshotPurpose {
    Link {
        openings: u32,
    },
    Emergency {
        contact_key: String,
        safety_number: String,
        delay_hours: u32,
        whole_vault: bool,
    },
}

#[derive(Debug, Serialize, Type)]
pub struct SnapshotStatus {
    id: String,
    expires_ms: f64,
    openings: u32,
    delay_ms: f64,
    ready_ms: Option<f64>,
    escrow: bool,
}

fn js_ms(v: u64) -> f64 {
    // The relay bounds expiry to 366 days after the current Unix time.
    #[expect(
        clippy::cast_precision_loss,
        reason = "Unix milliseconds fit JS safe integers"
    )]
    let v = v as f64;
    v
}

impl From<Summary> for SnapshotStatus {
    fn from(status: Summary) -> Self {
        Self {
            id: status.id.to_string(),
            expires_ms: js_ms(status.expires_ms),
            openings: status.openings,
            delay_ms: js_ms(status.delay_ms),
            ready_ms: status.ready_ms.map(js_ms),
            escrow: status.escrow,
        }
    }
}

#[derive(Debug, Deserialize, Type)]
#[serde(rename_all = "snake_case")]
pub enum SnapshotAction {
    Open,
    Request,
    Claim,
}

#[derive(Debug, Serialize, Type)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum SnapshotReceipt {
    Requested { status: SnapshotStatus },
    Saved { items: u32 },
}

fn hours(hours: u32) -> Duration {
    Duration::from_secs(u64::from(hours) * 3600)
}

/// The full link goes directly to the secure clipboard.
#[tauri::command]
#[specta::specta]
pub async fn snapshot_issue(
    app: AppHandle,
    vault: String,
    issue: SnapshotIssue,
    passphrase: Option<String>,
    master_password: String,
) -> CommandResult<String> {
    command(Step::Vault, async {
        let vault = parse_vault_id(&vault)?;
        let passphrase = passphrase.map(SecretString::from);
        let password = SecretString::from(master_password);
        let items = issue
            .items
            .iter()
            .map(|id| id.parse::<ItemId>().map_err(|_| ErrorCode::InvalidInput))
            .collect::<Result<Vec<_>, _>>()?;
        let expires = hours(issue.expires_hours);
        blocking(app, move |s| {
            s.verify_password(&password)?;
            let delay = Duration::from_secs(s.settings().clipboard_clear_seconds.into());
            s.with_vault_id(vault, |v| {
                let issued = match issue.purpose {
                    SnapshotPurpose::Link { openings } => {
                        let [id] = items.as_slice() else {
                            return Err(ErrorCode::InvalidInput.into());
                        };
                        v.issue_share_link(*id, expires, openings, passphrase.as_ref())?
                    }
                    SnapshotPurpose::Emergency {
                        contact_key,
                        safety_number,
                        delay_hours,
                        whole_vault,
                    } => {
                        let key =
                            MemberKey::parse(&contact_key).map_err(|_| ErrorCode::InvalidInput)?;
                        if key.safety_number().split_whitespace().collect::<String>()
                            != safety_number.split_whitespace().collect::<String>()
                        {
                            return Err(ErrorCode::InvalidInput.into());
                        }
                        if whole_vault {
                            v.issue_vault_escrow(&key, hours(delay_hours), expires)?
                        } else {
                            v.issue_emergency_share(&items, &key, hours(delay_hours), expires)?
                        }
                    }
                };
                s.clipboard.copy(
                    Zeroizing::new(issued.link.expose_secret().to_owned()),
                    delay,
                )?;
                Ok(issued.id.to_string())
            })
        })
        .await
    })
    .await
}

#[tauri::command]
#[specta::specta]
pub async fn snapshot_list(app: AppHandle, vault: String) -> CommandResult<Vec<SnapshotStatus>> {
    command(Step::Vault, async {
        let vault = parse_vault_id(&vault)?;
        blocking(app, move |s| {
            s.with_vault_id(vault, |v| {
                Ok(v.snapshot_shares()?
                    .into_iter()
                    .map(SnapshotStatus::from)
                    .collect())
            })
        })
        .await
    })
    .await
}

#[tauri::command]
#[specta::specta]
pub async fn snapshot_revoke(app: AppHandle, vault: String, id: String) -> CommandResult<()> {
    command(Step::Vault, async {
        let vault = parse_vault_id(&vault)?;
        let id = id.parse::<ShareId>().map_err(|_| ErrorCode::InvalidInput)?;
        blocking(app, move |s| {
            s.with_vault_id(vault, |v| Ok(v.revoke_snapshot_share(id)?))
        })
        .await
    })
    .await
}

#[tauri::command]
#[specta::specta]
pub async fn snapshot_receive(
    app: AppHandle,
    vault: String,
    action: SnapshotAction,
    link: String,
    passphrase: Option<String>,
) -> CommandResult<SnapshotReceipt> {
    command(Step::Vault, async {
        let vault = parse_vault_id(&vault)?;
        let link =
            ShareLink::parse(&SecretString::from(link)).map_err(rs_pass_vault::Error::from)?;
        let passphrase = passphrase.map(SecretString::from);
        blocking(app, move |s| {
            let receipt = s.with_vault_id(vault, |v| {
                let count = match action {
                    SnapshotAction::Open => v.open_snapshot_share(&link, passphrase.as_ref())?,
                    SnapshotAction::Request => {
                        return Ok(SnapshotReceipt::Requested {
                            status: v.request_emergency_share(&link)?.into(),
                        });
                    }
                    SnapshotAction::Claim => v.claim_emergency_share(&link)?,
                };
                Ok(SnapshotReceipt::Saved {
                    items: u32::try_from(count).map_err(|_| ErrorCode::InvalidInput)?,
                })
            })?;
            if matches!(receipt, SnapshotReceipt::Saved { .. }) {
                s.sync.request();
            }
            Ok(receipt)
        })
        .await
    })
    .await
}
