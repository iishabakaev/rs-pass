//! Designated vault's configured account directory. Results are unverified candidates.

use rs_pass_diagnostics::Step;
use rs_pass_vault::{AccountLookup, MemberKey, SyncServerTransport};
use serde::Serialize;
use specta::Type;
use tauri::AppHandle;

use super::MemberKeyView;
use crate::commands::blocking;
use crate::error::{CommandResult, ErrorCode, command};
use crate::item_view::parse_vault_id;
use crate::state::Session;

#[derive(Debug, Serialize, Type)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum DirectoryLookup {
    Unavailable,
    NotFound,
    Found { member: MemberKeyView },
}

/// Checks capability without sending any email address.
#[tauri::command]
#[specta::specta]
pub async fn vault_directory_supported(app: AppHandle, vault: String) -> CommandResult<bool> {
    command(Step::Sync, async {
        directory_request(app, &vault, false, |transport| {
            Ok(transport.supports_account_discovery()?)
        })
        .await
    })
    .await
}

/// Find an unverified candidate by exact email in the configured directory.
#[tauri::command]
#[specta::specta]
pub async fn vault_directory_lookup(
    app: AppHandle,
    vault: String,
    email: String,
) -> CommandResult<DirectoryLookup> {
    command(Step::Sync, async {
        directory_request(
            app,
            &vault,
            DirectoryLookup::Unavailable,
            move |transport| {
                Ok(match transport.lookup_account(&email)? {
                    AccountLookup::Unsupported => DirectoryLookup::Unavailable,
                    AccountLookup::NotFound => DirectoryLookup::NotFound,
                    AccountLookup::Found(member) => DirectoryLookup::Found {
                        member: MemberKeyView::from(&member as &MemberKey),
                    },
                })
            },
        )
        .await
    })
    .await
}

async fn directory_request<T: Send + 'static>(
    app: AppHandle,
    vault: &str,
    detached: T,
    request: impl FnOnce(SyncServerTransport) -> CommandResult<T> + Send + 'static,
) -> CommandResult<T> {
    let vault = parse_vault_id(vault)?;
    blocking(app, move |s: &Session| {
        let (transport, generation, server) = s.with_vault_id(vault, |v| {
            Ok((
                v.account_directory_transport()?,
                s.generation(),
                v.sync_server()?,
            ))
        })?;
        let Some(transport) = transport else {
            return Ok(detached);
        };
        let reply = request(transport)?;
        s.with_vault_id(vault, |v| {
            if s.generation() != generation {
                return Err(ErrorCode::Locked.into());
            }
            if v.sync_server()? != server {
                return Ok(detached);
            }
            Ok(reply)
        })
    })
    .await
}
