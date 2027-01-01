//! Vaults of the account (`docs/product/desktop.md` § Vaults): list, add, rename, delete.

use rs_pass_diagnostics::Step;
use rs_pass_model::VaultId;
use rs_pass_vault::{Role, Scope, Vault};
use secrecy::SecretString;
use serde::Serialize;
use specta::Type;
use tauri::AppHandle;

pub(crate) mod activity_travel;
pub mod backup;
pub mod recreate;

use super::blocking;
use super::sharing::MemberRole;
use crate::error::{CommandResult, ErrorCode, command};
use crate::item_view::parse_vault_id;
use crate::state::{Account, Session};

const NAME_MAX: usize = 64;

#[derive(Debug, Serialize, Type)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "independent facts the vault list and sharing dialog show"
)]
pub struct VaultSummary {
    pub id: String,
    /// Local to this device; never synced.
    pub name: String,
    /// Created with the account; default target for new items, imports and passkeys.
    pub personal: bool,
    /// Items outside the trash.
    pub items: u32,
    /// This account's role; `owner` for a vault never shared.
    pub role: MemberRole,
    /// Has other members (current or removed).
    pub shared: bool,
    /// Shared with this account by someone else: it can leave.
    pub can_leave: bool,
    /// Replaced by a recreated vault: read-only, no longer syncs.
    pub archived: bool,
    /// This device suggests the vault's logins while locked (autofill and browser extension).
    pub suggest_while_locked: bool,
    /// This account owned the vault and is frozen out (two Secret Key changes at once) with no
    /// other owner to re-admit it: only `vault_recreate` helps.
    pub can_recreate: bool,
}

#[tauri::command]
#[specta::specta]
pub async fn vault_list(app: AppHandle) -> CommandResult<Vec<VaultSummary>> {
    command(Step::Vault, async { blocking(app, list).await }).await
}

/// New, empty vault opened by the same master password and Secret Key.
#[tauri::command]
#[specta::specta]
pub async fn vault_add(app: AppHandle, name: String) -> CommandResult<VaultSummary> {
    command(Step::Vault, async {
        blocking(app, move |s| add(s, &name)).await
    })
    .await
}

#[tauri::command]
#[specta::specta]
pub async fn vault_rename(app: AppHandle, id: String, name: String) -> CommandResult<()> {
    command(Step::Vault, async {
        blocking(app, move |s| rename(s, &id, &name)).await
    })
    .await
}

/// Deletes a vault (not the personal one) from this device, after the master password. Its
/// sync folder, server and other devices keep it.
#[tauri::command]
#[specta::specta]
pub async fn vault_delete(
    app: AppHandle,
    id: String,
    master_password: String,
) -> CommandResult<()> {
    command(Step::Vault, async {
        let id = parse_vault_id(&id)?;
        let master = SecretString::from(master_password);
        let handle = app.clone();
        blocking(app, move |s| delete(s, id, &master)).await?;
        crate::ssh_agent::refresh_keys(&handle);
        // iOS keyboard suggestions still list the deleted vault's logins until replaced.
        #[cfg(mobile)]
        crate::mobile::locked::refresh_later(&handle);
        Ok(())
    })
    .await
}

pub(crate) fn delete(s: &Session, id: VaultId, master: &SecretString) -> CommandResult<()> {
    s.verify_password(master)?;
    // No sync round of the vault runs while it goes.
    let round = s.sync.round(id);
    let _round = crate::sync::guard(&round);
    let vault = s.with_account(|a| {
        let vault = a.vault(id).ok_or(ErrorCode::NotFound)?;
        if !vault.deletable_in(&s.data_dir) {
            return Err(ErrorCode::InvalidInput.into());
        }
        a.remove(id).ok_or_else(|| ErrorCode::InvalidInput.into())
    })?;
    s.sync.forget(id);
    s.p2p.stop(id);
    Ok(vault.delete_local(&s.data_dir, Some(s.key_store.as_ref()))?)
}

pub(crate) fn list(s: &Session) -> CommandResult<Vec<VaultSummary>> {
    s.with_account(|a| {
        a.vaults()
            .iter()
            .map(|v| summary(v, v.id() == a.personal_id()))
            .collect()
    })
}

pub(crate) fn add(s: &Session, name: &str) -> CommandResult<VaultSummary> {
    s.with_account(|a| {
        let name = checked_name(a, name, None)?;
        let mut vault = a.anchor().create_vault(a.kek(), &s.data_dir, &name)?;
        // The default match rule is set for the whole account on this device.
        vault.set_default_url_rule(a.anchor().default_url_rule()?)?;
        let out = summary(&vault, false)?;
        a.add(vault);
        Ok(out)
    })
}

/// Keeps this vault in or out of locked suggestions on this device; mobile re-seals or deletes
/// the locked indexes right away.
#[tauri::command]
#[specta::specta]
pub async fn vault_set_suggest_while_locked(
    app: AppHandle,
    vault: String,
    enabled: bool,
) -> CommandResult<()> {
    command(Step::Vault, async {
        let id = parse_vault_id(&vault)?;
        let handle = app.clone();
        blocking(app, move |s| {
            s.with_vault_id(id, |v| Ok(v.set_suggest_while_locked(enabled)?))?;
            #[cfg(mobile)]
            crate::mobile::locked::refresh(&handle, s)?;
            #[cfg(desktop)]
            let _ = handle;
            Ok(())
        })
        .await
    })
    .await
}

pub(crate) fn rename(s: &Session, id: &str, name: &str) -> CommandResult<()> {
    let id = parse_vault_id(id)?;
    s.with_account(|a| {
        let name = checked_name(a, name, Some(id))?;
        Ok(a.vault(id).ok_or(ErrorCode::NotFound)?.set_name(&name)?)
    })
}

/// Trimmed, 1..=64 characters, unique in the account ignoring case (the CLI picks vaults by
/// name).
fn checked_name(
    a: &Account,
    name: &str,
    renaming: Option<rs_pass_model::VaultId>,
) -> CommandResult<String> {
    let name = name.trim();
    if name.is_empty() || name.chars().count() > NAME_MAX {
        return Err(ErrorCode::InvalidInput.into());
    }
    for v in a.vaults().iter().filter(|v| Some(v.id()) != renaming) {
        if v.name()?.eq_ignore_ascii_case(name) {
            return Err(ErrorCode::VaultNameTaken.into());
        }
    }
    Ok(name.to_owned())
}

pub(crate) fn summary(v: &Vault, personal: bool) -> CommandResult<VaultSummary> {
    let members = v.members()?;
    let me = members.iter().find(|m| m.me && !m.removed);
    let archived = v.archived_to()?.is_some();
    let frozen_owner = members
        .iter()
        .any(|m| m.me && m.removed && m.role == Role::Owner);
    let other_owner = members
        .iter()
        .any(|m| !m.me && !m.removed && m.role == Role::Owner);
    Ok(VaultSummary {
        id: v.id().to_string(),
        name: v.name()?,
        personal,
        items: u32::try_from(v.list(Scope::Active)?.len()).unwrap_or(u32::MAX),
        // Removed: nothing more to write; reads what synced before.
        role: me.map_or(MemberRole::Viewer, |m| m.role.into()),
        shared: members.len() > 1,
        can_leave: me.is_some() && !v.created_by_me()?,
        archived,
        suggest_while_locked: v.suggest_while_locked()?,
        can_recreate: !archived && frozen_owner && !other_owner,
    })
}

#[cfg(test)]
mod tests {
    use secrecy::SecretString;

    use crate::commands::tests::{PASSWORD, login, session};
    use crate::commands::{health, items, vault};
    use crate::error::{CommandResult, ErrorCode};
    use crate::item_view::ItemFilter;

    #[test]
    fn locked_suggestions_are_on_until_turned_off_per_vault() -> CommandResult<()> {
        let dir = tempfile::tempdir().expect("tempdir");
        let s = session(&dir);
        vault::create(&s, &SecretString::from(PASSWORD))?;
        let work = super::add(&s, "Work")?;
        assert!(work.suggest_while_locked);
        let id = work.id.parse().expect("id");
        s.with_vault_id(id, |v| Ok(v.set_suggest_while_locked(false)?))?;
        let listed = super::list(&s)?;
        let flags: Vec<bool> = listed.iter().map(|v| v.suggest_while_locked).collect();
        assert_eq!(flags, [true, false]);
        Ok(())
    }

    #[test]
    fn one_unlock_opens_every_vault_and_items_move_between_them() -> CommandResult<()> {
        let dir = tempfile::tempdir().expect("tempdir");
        let s = session(&dir);
        let password = SecretString::from(PASSWORD);
        vault::create(&s, &password)?;
        let personal = items::create(&s, &login(Some("same-pass")))?;
        let work = super::add(&s, " Work ")?;
        let taken = super::add(&s, "work").unwrap_err();
        assert_eq!(taken.code, ErrorCode::VaultNameTaken);
        let shared = items::create_in(&s, &login(Some("same-pass")), Some(&work.id))?;

        let all = items::list(&s, &ItemFilter::default())?;
        assert_eq!(all.len(), 2);
        let only_work = ItemFilter {
            vault: Some(work.id.clone()),
            ..ItemFilter::default()
        };
        assert_eq!(items::list(&s, &only_work)?.len(), 1);
        assert_eq!(items::get(&s, &shared)?.vault_id, work.id);
        assert_eq!(
            health::report(&s)?.reused.len(),
            1,
            "reuse is found across vaults"
        );

        items::update(&s, &personal, &login(Some("newer-pass")))?;
        let moved = items::move_to(&s, &personal, &work.id)?;
        assert_eq!(moved, personal, "id kept");
        assert_eq!(items::get(&s, &moved)?.vault_id, work.id);
        assert_eq!(items::history(&s, &moved)?.len(), 1, "history moves along");

        super::rename(&s, &work.id, "Family")?;
        s.lock();
        vault::unlock(&s, &password, None)?;
        let names: Vec<_> = super::list(&s)?
            .into_iter()
            .map(|v| (v.name, v.items))
            .collect();
        assert_eq!(
            names,
            [("Personal".to_owned(), 0), ("Family".to_owned(), 2)]
        );
        Ok(())
    }

    #[test]
    fn deleting_a_vault_needs_the_password_and_spares_the_personal_one() -> CommandResult<()> {
        let dir = tempfile::tempdir().expect("tempdir");
        let s = session(&dir);
        let password = SecretString::from(PASSWORD);
        vault::create(&s, &password)?;
        let work = super::add(&s, "Work")?;
        let id = work.id.parse().expect("id");
        let file = rs_pass_vault::vault_path_in(dir.path(), id);
        let wrong = super::delete(&s, id, &SecretString::from("wrong password")).unwrap_err();
        assert_eq!(wrong.code, ErrorCode::WrongPassword);
        assert!(file.exists());

        super::delete(&s, id, &password)?;
        assert!(!file.exists());
        // A background round that listed it before: skipped, no failure reported.
        assert!(crate::commands::sync::sync_once(&s, id)?.is_none());
        let names: Vec<String> = super::list(&s)?.into_iter().map(|v| v.name).collect();
        assert_eq!(names, ["Personal"]);
        let personal = super::list(&s)?[0].id.parse().expect("id");
        let refused = super::delete(&s, personal, &password).unwrap_err();
        assert_eq!(refused.code, ErrorCode::InvalidInput);
        s.lock();
        vault::unlock(&s, &password, None)?;
        assert_eq!(super::list(&s)?.len(), 1);
        Ok(())
    }
}
