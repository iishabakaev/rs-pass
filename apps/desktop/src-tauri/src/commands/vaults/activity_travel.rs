use rs_pass_diagnostics::Step;
use rs_pass_model::VaultId;
use rs_pass_vault::travel;
use secrecy::SecretString;
use serde::Serialize;
use specta::Type;
use tauri::AppHandle;

use crate::commands::blocking;
use crate::error::{CommandResult, command};
use crate::item_view::{iso, parse_vault_id};
use crate::state::Session;

#[derive(Debug, Serialize, Type)]
pub struct HumanActivityEntry {
    pub at: String,
    pub item_id: String,
    pub action: String,
    pub source: String,
    pub device_id: String,
    pub member: Option<String>,
}

#[tauri::command]
#[specta::specta]
pub async fn vault_human_activity(
    app: AppHandle,
    id: String,
) -> CommandResult<Vec<HumanActivityEntry>> {
    command(
        Step::Vault,
        blocking(app, move |s| {
            s.with_vault_id(parse_vault_id(&id)?, |v| {
                Ok(v.human_activity()?
                    .into_iter()
                    .map(|entry| HumanActivityEntry {
                        at: iso(entry.at),
                        item_id: entry.item.to_string(),
                        action: entry.action.as_str().into(),
                        source: entry.source.as_str().into(),
                        device_id: entry.device.to_string(),
                        member: entry.member,
                    })
                    .collect())
            })
        }),
    )
    .await
}

#[tauri::command]
#[specta::specta]
pub async fn vault_travel_active(app: AppHandle) -> CommandResult<bool> {
    command(
        Step::Vault,
        blocking(app, |s| {
            s.with_account(|_| Ok(!travel::hidden(&s.data_dir)?.is_empty()))
        }),
    )
    .await
}

/// A nonempty list starts travel mode. An empty list recovers all hidden vaults.
#[tauri::command]
#[specta::specta]
pub async fn vault_travel_set(
    app: AppHandle,
    ids: Vec<String>,
    password: String,
) -> CommandResult<()> {
    command(Step::Vault, async {
        let password = SecretString::from(password);
        let ids = ids
            .iter()
            .map(|id| parse_vault_id(id))
            .collect::<CommandResult<Vec<_>>>()?;
        let handle = app.clone();
        blocking(app.clone(), move |s| {
            set(s, &ids, &password, || {
                #[cfg(target_os = "ios")]
                {
                    use rs_pass_tauri_plugin::MobileExt as _;
                    handle
                        .rs_pass()
                        .identities_clear()
                        .map_err(|_| crate::error::ErrorCode::Internal)?;
                }
                let _ = handle;
                Ok(())
            })
        })
        .await?;
        crate::autolock::lock(&app);
        Ok(())
    })
    .await
}

fn set(
    s: &Session,
    ids: &[VaultId],
    password: &SecretString,
    clear_platform_identities: impl FnOnce() -> CommandResult<()>,
) -> CommandResult<()> {
    s.verify_password(password)?;
    s.with_account(|account| {
        if !ids.is_empty() {
            travel::require_inactive(&s.data_dir)?;
            let eligible = account.vaults();
            if ids
                .iter()
                .any(|id| !eligible.iter().any(|vault| vault.id() == *id))
            {
                return Err(crate::error::ErrorCode::InvalidInput.into());
            }
        }
        clear_platform_identities()?;
        for &id in ids {
            rs_pass_vault::remove_locked_index(&s.data_dir, id)?;
        }
        if ids.is_empty() {
            travel::disable(&s.data_dir, account.kek())?;
        } else {
            travel::enable(&s.data_dir, account.kek(), ids)?;
        }
        Ok(())
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::commands::{items, tests as fixtures, vault, vaults};
    use crate::error::ErrorCode;

    #[test]
    fn only_vault_can_travel_and_account_authentication_is_recovery_only() -> CommandResult<()> {
        let dir = tempfile::tempdir().expect("tempdir");
        let session = fixtures::session(&dir);
        let password = SecretString::from(fixtures::PASSWORD);
        vault::create(&session, &password)?;
        let personal = fixtures::personal(&session);
        let item = items::create(&session, &fixtures::login(Some("synthetic")))?;

        set(&session, &[personal], &password, || Ok(()))?;
        session.lock();
        vault::unlock(&session, &password, None)?;
        assert!(vaults::list(&session)?.is_empty());
        assert_eq!(
            items::reveal(&session, &item, "password").unwrap_err().code,
            ErrorCode::NotFound
        );
        let denied = set(&session, &[], &SecretString::from("wrong"), || Ok(()))
            .expect_err("fresh password required");
        assert_eq!(denied.code, ErrorCode::WrongPassword);

        set(&session, &[], &password, || Ok(()))?;
        session.lock();
        vault::unlock(&session, &password, None)?;
        assert_eq!(vaults::list(&session)?.len(), 1);
        assert_eq!(
            items::reveal(&session, &item, "password")?.as_str(),
            "synthetic"
        );
        Ok(())
    }
}
