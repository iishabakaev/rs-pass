//! Recreate a shared vault this account can no longer change (`docs/product/desktop.md`
//! § Sharing, `docs/tech/sharing.md` § Rekey): a new vault with the same items, members
//! invited again; the old one stays read-only.

use rs_pass_diagnostics::Step;
use rs_pass_model::VaultId;
use secrecy::SecretString;
use serde::Serialize;
use specta::Type;
use tauri::AppHandle;

use super::{VaultSummary, summary};
use crate::commands::blocking;
use crate::commands::sharing::{MemberKeyView, MemberRole};
use crate::error::{CommandResult, ErrorCode, command};
use crate::item_view::parse_vault_id;
use crate::state::Session;

#[derive(Debug, Serialize, Type)]
pub struct InvitedMember {
    pub key: MemberKeyView,
    pub role: MemberRole,
}

#[derive(Debug, Serialize, Type)]
pub struct VaultRecreated {
    pub vault: VaultSummary,
    pub items: u32,
    /// Invited with their old role: they join the new vault like any shared vault.
    pub invited: Vec<InvitedMember>,
    /// Display label of the reattached server. A hidden deployment path is shown as `/…`.
    /// Without a server, set up sync for the new vault in Settings → Sync.
    pub server: Option<String>,
}

/// Owners frozen out of a vault (two Secret Key changes at once) with no other owner. Takes
/// the master password, like every membership change.
#[tauri::command]
#[specta::specta]
pub async fn vault_recreate(
    app: AppHandle,
    vault: String,
    master_password: String,
) -> CommandResult<VaultRecreated> {
    command(Step::Vault, async {
        let vault = parse_vault_id(&vault)?;
        let master = SecretString::from(master_password);
        blocking(app, move |s| {
            let out = recreate(s, vault, &master)?;
            s.sync.request();
            Ok(out)
        })
        .await
    })
    .await
}

pub(crate) fn recreate(
    s: &Session,
    id: VaultId,
    master: &SecretString,
) -> CommandResult<VaultRecreated> {
    s.verify_password(master)?;
    let old_server = s.with_vault_id(id, |v| Ok(v.sync_server()?))?;
    s.with_account(|a| {
        let (kek, old) = a.with_kek(id).ok_or(ErrorCode::NotFound)?;
        let recreated = old.recreate(kek, &s.data_dir)?;
        let mut vault = recreated.vault;
        // Same server as before; a server that wants a registration token, and a folder, are
        // left to the user (Settings → Sync).
        let server = old_server
            .filter(|url| vault.sync_attach_server(url, None).is_ok())
            .map(|url| rs_pass_vault::Vault::server_label(&url));
        let invited = recreated
            .members
            .iter()
            .map(|(key, role)| InvitedMember {
                key: MemberKeyView::from(key),
                role: (*role).into(),
            })
            .collect();
        let out = VaultRecreated {
            vault: summary(&vault, false)?,
            items: u32::try_from(recreated.items).unwrap_or(u32::MAX),
            invited,
            server,
        };
        a.add(vault);
        Ok(out)
    })
}

#[cfg(test)]
mod tests {
    use secrecy::SecretString;

    use crate::commands::tests::{PASSWORD, login, session};
    use crate::commands::{items, vault, vaults};
    use crate::error::{CommandResult, ErrorCode};
    use crate::item_view::ItemFilter;

    #[test]
    fn recreate_copies_items_and_archives_the_old_vault() -> CommandResult<()> {
        let dir = tempfile::tempdir().expect("tempdir");
        let s = session(&dir);
        let pw = SecretString::from(PASSWORD);
        vault::create(&s, &pw)?;
        let family = vaults::add(&s, "Family")?.id;
        items::create_in(&s, &login(Some("s3cret")), Some(&family))?;
        let id = family.parse().expect("id");

        let wrong = SecretString::from("wrong password");
        let refused = super::recreate(&s, id, &wrong).unwrap_err();
        assert_eq!(refused.code, ErrorCode::WrongPassword);

        let made = super::recreate(&s, id, &pw)?;
        assert_eq!((made.items, made.vault.name.as_str()), (1, "Family"));
        assert!(made.invited.is_empty() && made.server.is_none());
        let in_new = ItemFilter {
            vault: Some(made.vault.id.clone()),
            ..ItemFilter::default()
        };
        assert_eq!(items::list(&s, &in_new)?.len(), 1);
        let old = vaults::list(&s)?
            .into_iter()
            .find(|v| v.id == family)
            .expect("old vault");
        assert!(old.archived && !old.can_recreate);
        assert_eq!(old.name, "Family (archived)");
        let denied = items::create_in(&s, &login(None), Some(&family)).unwrap_err();
        assert_eq!(denied.code, ErrorCode::ReadOnly);
        Ok(())
    }
}
