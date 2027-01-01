//! Shared vaults (`docs/product/sharing.md`, `docs/product/desktop.md` § Sharing): members,
//! invite by member key + safety number, roles, remove, leave, join a vault shared with you.

use rs_pass_diagnostics::Step;
use rs_pass_model::VaultId;
use rs_pass_sync_proto::membership::UserId;
use rs_pass_vault::{MemberKey, Role, Vault, vault_path_in};
use secrecy::SecretString;
use serde::{Deserialize, Serialize};
use specta::Type;
use tauri::{AppHandle, Manager};

use super::blocking;
use super::vaults::{VaultSummary, summary};
use crate::error::{CommandResult, ErrorCode, command};
use crate::item_view::parse_vault_id;
use crate::state::Session;

pub mod audit;
pub mod directory;
pub mod join;
pub mod service;
pub mod snapshot;

pub use join::VaultsJoined;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Type)]
#[serde(rename_all = "snake_case")]
pub enum MemberRole {
    /// Changes members and writes items.
    Owner,
    Editor,
    /// Reads only.
    Viewer,
}

impl From<Role> for MemberRole {
    fn from(role: Role) -> Self {
        match role {
            Role::Owner => Self::Owner,
            Role::Editor => Self::Editor,
            Role::Viewer => Self::Viewer,
        }
    }
}

impl From<MemberRole> for Role {
    fn from(role: MemberRole) -> Self {
        match role {
            MemberRole::Owner => Self::Owner,
            MemberRole::Editor => Self::Editor,
            MemberRole::Viewer => Self::Viewer,
        }
    }
}

#[derive(Debug, Serialize, Type)]
pub struct MemberKeyView {
    /// `rsmk1-…`: public, handed to an owner who invites this account.
    pub key: String,
    /// Six groups of five digits, compared out of band before inviting.
    pub safety_number: String,
}

impl From<&MemberKey> for MemberKeyView {
    fn from(key: &MemberKey) -> Self {
        Self {
            key: key.to_text(),
            safety_number: key.safety_number(),
        }
    }
}

#[derive(Debug, Serialize, Type)]
pub struct MemberView {
    /// Opaque id for role changes and removal.
    pub user_id: String,
    pub key: MemberKeyView,
    pub role: MemberRole,
    pub removed: bool,
    /// This account.
    pub me: bool,
}

/// This account's member key (the same in every vault of the account).
#[tauri::command]
#[specta::specta]
pub async fn account_key(app: AppHandle) -> CommandResult<MemberKeyView> {
    command(Step::Account, async {
        blocking(app, |s| {
            s.with_vault(|v| Ok(MemberKeyView::from(&v.member_key())))
        })
        .await
    })
    .await
}

/// Parses a pasted member key and returns it normalized with its safety number.
#[tauri::command]
#[specta::specta]
pub async fn member_key_check(key: String) -> CommandResult<MemberKeyView> {
    command(Step::Account, async {
        let key = MemberKey::parse(&key).map_err(|_| ErrorCode::InvalidInput)?;
        Ok(MemberKeyView::from(&key))
    })
    .await
}

#[tauri::command]
#[specta::specta]
pub async fn vault_members(app: AppHandle, vault: String) -> CommandResult<Vec<MemberView>> {
    command(Step::Vault, async {
        let vault = parse_vault_id(&vault)?;
        blocking(app, move |s| members(s, vault)).await
    })
    .await
}

/// Invite: vault keys rotate to include the member; published on the next sync.
#[tauri::command]
#[specta::specta]
pub async fn vault_share(
    app: AppHandle,
    vault: String,
    key: String,
    role: MemberRole,
    master_password: String,
) -> CommandResult<()> {
    command(Step::Vault, async {
        let vault = parse_vault_id(&vault)?;
        let key = MemberKey::parse(&key).map_err(|_| ErrorCode::InvalidInput)?;
        let master = SecretString::from(master_password);
        changed(app, move |s| share(s, vault, key, role, &master)).await
    })
    .await
}

/// Invite after re-entering the master password: a script in the webview can't add a member.
pub(crate) fn share(
    s: &Session,
    vault: VaultId,
    key: MemberKey,
    role: MemberRole,
    master: &SecretString,
) -> CommandResult<()> {
    s.verify_password(master)?;
    s.with_vault_id(vault, |v| Ok(v.share(key, role.into())?))
}

#[tauri::command]
#[specta::specta]
pub async fn vault_set_role(
    app: AppHandle,
    vault: String,
    user_id: String,
    role: MemberRole,
    master_password: String,
) -> CommandResult<()> {
    command(Step::Vault, async {
        let vault = parse_vault_id(&vault)?;
        let user = parse_user_id(&user_id)?;
        let master = SecretString::from(master_password);
        changed(app, move |s| {
            s.verify_password(&master)?;
            s.with_vault_id(vault, |v| Ok(v.set_member_role(user, role.into())?))
        })
        .await
    })
    .await
}

/// The member's later changes are refused and keys rotate; they keep what already synced.
#[tauri::command]
#[specta::specta]
pub async fn vault_remove_member(
    app: AppHandle,
    vault: String,
    user_id: String,
    master_password: String,
) -> CommandResult<()> {
    command(Step::Vault, async {
        let vault = parse_vault_id(&vault)?;
        let user = parse_user_id(&user_id)?;
        let master = SecretString::from(master_password);
        changed(app, move |s| {
            s.verify_password(&master)?;
            s.with_vault_id(vault, |v| Ok(v.remove_member(user)?))
        })
        .await
    })
    .await
}

/// Leave a shared vault; the local copy stays until `vault_delete`.
#[tauri::command]
#[specta::specta]
pub async fn vault_leave(app: AppHandle, vault: String) -> CommandResult<()> {
    command(Step::Vault, async {
        let vault = parse_vault_id(&vault)?;
        changed(app, move |s| leave(s, vault)).await
    })
    .await
}

/// Folder picker, then joins every vault there that is this account's or shared with it
/// (or the one vault directory picked). `null` if cancelled.
#[tauri::command]
#[specta::specta]
pub async fn vault_join_shared_folder(app: AppHandle) -> CommandResult<Option<VaultsJoined>> {
    command(Step::Vault, async {
        let generation = app.state::<Session>().generation();
        let Some(folder) = super::sync::pick_folder(&app).await? else {
            return Ok(None);
        };
        let handle = app.clone();
        let joined = blocking(app, move |s| {
            super::sync::check_picker_generation(s, generation)?;
            join::join_folder(s, &folder)?.or_error()
        })
        .await?;
        crate::sync::after_unlock(&handle);
        Ok(Some(joined))
    })
    .await
}

/// Every vault in rs-pass's iCloud Drive folder this account may open (macOS, iOS).
#[tauri::command]
#[specta::specta]
pub async fn vault_join_shared_icloud(app: AppHandle) -> CommandResult<VaultsJoined> {
    command(Step::Vault, async {
        let handle = app.clone();
        let joined = blocking(app, move |s| {
            join::join_folder(s, &super::sync::icloud_folder()?)?.or_error()
        })
        .await?;
        crate::sync::after_unlock(&handle);
        Ok(joined)
    })
    .await
}

/// Joins the vaults `vault_ids` (this account's or shared with it) from a sync server.
#[tauri::command]
#[specta::specta]
pub async fn vault_join_shared_server(
    app: AppHandle,
    server: String,
    vault_ids: Vec<String>,
) -> CommandResult<VaultsJoined> {
    command(Step::Vault, async {
        let ids = join::parse_ids(&vault_ids)?;
        let handle = app.clone();
        let joined = blocking(app, move |s| {
            join::join_server(s, server.trim(), &ids)?.or_error()
        })
        .await?;
        crate::sync::after_unlock(&handle);
        Ok(joined)
    })
    .await
}

/// Runs a membership change, then asks for a sync to publish it.
async fn changed(
    app: AppHandle,
    f: impl FnOnce(&Session) -> CommandResult<()> + Send + 'static,
) -> CommandResult<()> {
    blocking(app, move |s| {
        f(s)?;
        s.sync.request();
        Ok(())
    })
    .await
}

pub(crate) fn leave(s: &Session, vault: VaultId) -> CommandResult<()> {
    s.with_vault_id(vault, |v| match v.leave() {
        Err(rs_pass_vault::Error::NotMember) if is_member(v) => Err(ErrorCode::CannotLeave.into()),
        other => Ok(other?),
    })
}

pub(crate) fn members(s: &Session, vault: VaultId) -> CommandResult<Vec<MemberView>> {
    s.with_vault_id(vault, |v| {
        Ok(v.members()?
            .into_iter()
            .map(|m| MemberView {
                user_id: hex(&m.key.user_id),
                key: MemberKeyView::from(&m.key),
                role: m.role.into(),
                removed: m.removed,
                me: m.me,
            })
            .collect())
    })
}

pub(crate) fn join(
    s: &Session,
    id: VaultId,
    open: impl FnOnce(&Vault, &rs_pass_crypto::Kek, &std::path::Path) -> rs_pass_vault::Result<Vault>,
) -> CommandResult<VaultSummary> {
    s.with_account(|a| {
        if a.vault(id).is_some() {
            return Err(ErrorCode::AlreadyInitialized.into());
        }
        let path = vault_path_in(&s.data_dir, id);
        let rule = a.anchor().default_url_rule()?;
        let mut vault = open(a.anchor(), a.kek(), &path)?;
        vault.set_default_url_rule(rule)?;
        let out = summary(&vault, false)?;
        a.add(vault);
        Ok(out)
    })
}

/// A current member who still cannot leave is the creator.
fn is_member(v: &Vault) -> bool {
    v.members()
        .is_ok_and(|all| all.iter().any(|m| m.me && !m.removed))
}

pub(crate) fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    bytes.iter().fold(String::new(), |mut out, b| {
        let _ = write!(out, "{b:02x}");
        out
    })
}

pub(crate) fn parse_user_id(text: &str) -> CommandResult<UserId> {
    let bytes: Vec<u8> = (0..text.len())
        .step_by(2)
        .map(|i| {
            text.get(i..i + 2)
                .and_then(|h| u8::from_str_radix(h, 16).ok())
        })
        .collect::<Option<_>>()
        .ok_or(ErrorCode::InvalidInput)?;
    bytes.try_into().map_err(|_| ErrorCode::InvalidInput.into())
}

#[cfg(test)]
mod tests;
