//! Service accounts of a shared vault (`docs/product/machine-secrets.md`, desktop.md
//! § Sharing): create (token shown once), list, remove, add to another vault. Changes take the
//! master password, like every membership change.

use rs_pass_diagnostics::Step;
use rs_pass_model::VaultId;
use rs_pass_sync_proto::membership::UserId;
use rs_pass_vault::{ServiceAccount, Vault};
use secrecy::SecretString;
use serde::Serialize;
use specta::Type;
use tauri::AppHandle;
use zeroize::Zeroizing;

use super::{MemberRole, hex, parse_user_id};
use crate::commands::blocking;
use crate::error::{CommandResult, ErrorCode, command};
use crate::item_view::parse_vault_id;
use crate::state::Session;

#[derive(Debug, Serialize, Type)]
pub struct ServiceAccountView {
    /// Member user id, hex: what `service_account_remove` takes.
    pub user_id: String,
    pub name: String,
    pub role: MemberRole,
    pub removed: bool,
}

#[tauri::command]
#[specta::specta]
pub async fn service_accounts(
    app: AppHandle,
    vault: String,
) -> CommandResult<Vec<ServiceAccountView>> {
    command(Step::Service, async {
        let vault = parse_vault_id(&vault)?;
        blocking(app, move |s| s.with_vault_id(vault, list)).await
    })
    .await
}

/// New service account in `vault` and, with the same token, in `also` (each a vault this
/// account owns on a sync server). Returns the token: shown once, never stored here.
#[tauri::command]
#[specta::specta]
pub async fn service_account_create(
    app: AppHandle,
    vault: String,
    also: Vec<String>,
    name: String,
    role: MemberRole,
    master_password: String,
) -> CommandResult<String> {
    command(Step::Service, async {
        let vault = parse_vault_id(&vault)?;
        let also = also
            .iter()
            .map(|v| parse_vault_id(v))
            .collect::<CommandResult<Vec<_>>>()?;
        let master = SecretString::from(master_password);
        blocking(app, move |s| {
            let token = create(s, vault, &also, &name, role, &master)?;
            s.sync.request();
            Ok(token.as_str().to_owned())
        })
        .await
    })
    .await
}

/// Refuses the account's device in `vault` and rotates the vault keys.
#[tauri::command]
#[specta::specta]
pub async fn service_account_remove(
    app: AppHandle,
    vault: String,
    user_id: String,
    master_password: String,
) -> CommandResult<()> {
    command(Step::Service, async {
        let vault = parse_vault_id(&vault)?;
        let user = parse_user_id(&user_id)?;
        let master = SecretString::from(master_password);
        blocking(app, move |s| {
            remove(s, vault, user, &master)?;
            s.sync.request();
            Ok(())
        })
        .await
    })
    .await
}

pub(crate) fn remove(
    s: &Session,
    vault: VaultId,
    user: UserId,
    master: &SecretString,
) -> CommandResult<()> {
    s.verify_password(master)?;
    s.with_vault_id(vault, |v| {
        if !v.service_accounts()?.iter().any(|(u, _)| *u == user) {
            return Err(ErrorCode::NotFound.into());
        }
        Ok(v.remove_member(user)?)
    })
}

/// Adds the account behind `token` to `vault` under the local `name` (blank: the name it was
/// created with); returns its new token (now naming `vault` too).
#[tauri::command]
#[specta::specta]
pub async fn service_account_add(
    app: AppHandle,
    vault: String,
    token: String,
    name: String,
    role: MemberRole,
    master_password: String,
) -> CommandResult<String> {
    command(Step::Service, async {
        let vault = parse_vault_id(&vault)?;
        let token = Zeroizing::new(token);
        let master = SecretString::from(master_password);
        blocking(app, move |s| {
            s.verify_password(&master)?;
            let account =
                ServiceAccount::parse(token.trim()).map_err(|_| ErrorCode::InvalidInput)?;
            let name = if name.trim().is_empty() {
                account.name().unwrap_or_default()
            } else {
                name
            };
            let name = checked_name(&name)?.to_owned();
            let token = s.with_vault_id(vault, |v| add(v, account, &name, role))?;
            s.sync.request();
            Ok(token.as_str().to_owned())
        })
        .await
    })
    .await
}

pub(crate) fn list(v: &mut Vault) -> CommandResult<Vec<ServiceAccountView>> {
    let members = v.members()?;
    Ok(v.service_accounts()?
        .into_iter()
        .filter_map(|(user, name)| {
            let member = members.iter().find(|m| m.key.user_id == user)?;
            Some(ServiceAccountView {
                user_id: hex(&user),
                name,
                role: member.role.into(),
                removed: member.removed,
            })
        })
        .collect())
}

pub(crate) fn create(
    s: &Session,
    vault: VaultId,
    also: &[VaultId],
    name: &str,
    role: MemberRole,
    master: &SecretString,
) -> CommandResult<Zeroizing<String>> {
    s.verify_password(master)?;
    let name = checked_name(name)?;
    let mut token = s.with_vault_id(vault, |v| Ok(v.create_service_account(name, role.into())?))?;
    for &other in also.iter().filter(|&&o| o != vault) {
        let account = ServiceAccount::parse(&token).map_err(|_| ErrorCode::Internal)?;
        token = s.with_vault_id(other, |v| add(v, account, name, role))?;
    }
    Ok(token)
}

fn add(
    v: &mut Vault,
    account: ServiceAccount,
    name: &str,
    role: MemberRole,
) -> CommandResult<Zeroizing<String>> {
    if v.sync_server()?.is_none() {
        return Err(ErrorCode::NotAttached.into());
    }
    Ok(v.add_service_account(account, name, role.into())?)
}

/// Trimmed, 1..=64 characters.
fn checked_name(name: &str) -> CommandResult<&str> {
    let name = name.trim();
    if name.is_empty() || name.chars().count() > 64 {
        return Err(ErrorCode::InvalidInput.into());
    }
    Ok(name)
}

#[cfg(test)]
mod tests {
    use secrecy::SecretString;

    use super::{MemberRole, create, list, remove};
    use crate::commands::sharing::audit;
    use crate::commands::tests::{PASSWORD, login, server, session};
    use crate::commands::{items, sync, vault, vaults};
    use crate::error::{CommandResult, ErrorCode};

    #[test]
    fn service_accounts_need_the_password_span_vaults_and_are_audited() -> CommandResult<()> {
        let dir = tempfile::tempdir().expect("tempdir");
        let srv = server(&dir);
        let s = session(&dir);
        let pw = SecretString::from(PASSWORD);
        vault::create(&s, &pw)?;
        let mut ids = Vec::new();
        for name in ["Prod", "Staging"] {
            let id = vaults::add(&s, name)?.id;
            items::create_in(&s, &login(Some("s3cret")), Some(&id))?;
            let id = id.parse().expect("id");
            s.with_vault_id(id, |v| Ok(v.sync_attach_server(&srv.url, None)?))?;
            sync::sync_once(&s, id)?;
            ids.push(id);
        }
        let (prod, staging) = (ids[0], ids[1]);

        let wrong = SecretString::from("wrong password");
        let refused = create(&s, prod, &[], "ci", MemberRole::Viewer, &wrong).unwrap_err();
        assert_eq!(refused.code, ErrorCode::WrongPassword);

        let token = create(&s, prod, &[staging], "ci", MemberRole::Viewer, &pw)?;
        assert!(token.starts_with("rsst1-"), "token format");
        let listed = s.with_vault_id(prod, list)?;
        assert_eq!(
            (listed.len(), listed[0].name.as_str(), listed[0].role),
            (1, "ci", MemberRole::Viewer)
        );
        let in_staging = s.with_vault_id(staging, list)?;
        assert_eq!(
            in_staging[0].name, "ci",
            "added to the second vault, named there too"
        );

        let user = super::parse_user_id(&listed[0].user_id)?;
        let refused = remove(&s, prod, user, &wrong).unwrap_err();
        assert_eq!(refused.code, ErrorCode::WrongPassword);
        remove(&s, prod, user, &pw)?;
        assert!(s.with_vault_id(prod, list)?[0].removed);

        let rows = audit::entries(&s, prod, rs_pass_model::Timestamp(0))?;
        assert!(
            rows.iter().all(|r| r.reader.kind == audit::ReaderKind::You),
            "only this account read so far"
        );
        Ok(())
    }

    #[test]
    fn owner_deletes_a_vault_from_the_server_with_the_password() -> CommandResult<()> {
        let dir = tempfile::tempdir().expect("tempdir");
        let srv = server(&dir);
        let s = session(&dir);
        let pw = SecretString::from(PASSWORD);
        vault::create(&s, &pw)?;
        let id = vaults::add(&s, "Team")?.id.parse().expect("id");
        s.with_vault_id(id, |v| Ok(v.sync_attach_server(&srv.url, None)?))?;
        sync::sync_once(&s, id)?;

        let wrong = SecretString::from("wrong password");
        let refused = sync::delete_from_server(&s, id, &wrong).unwrap_err();
        assert_eq!(refused.code, ErrorCode::WrongPassword);
        assert!(sync::status(&s, id)?.server.is_some());

        let status = sync::delete_from_server(&s, id, &pw)?;
        assert!(status.server.is_none(), "detached after the delete");
        Ok(())
    }
}
