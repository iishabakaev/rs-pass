//! Join further vaults into the unlocked account: every vault of a folder, or several vault
//! ids of a server (`docs/product/sync.md` § Several vaults). Own vaults open with the account
//! key; vaults shared with this account as a member.

use std::path::Path;

use rs_pass_crypto::Kek;
use rs_pass_diagnostics::Step;
use rs_pass_model::VaultId;
use rs_pass_vault::Vault;
use serde::Serialize;
use specta::Type;

use crate::commands::sync::all::SyncVaultError;
use crate::commands::vaults::VaultSummary;
use crate::error::{CommandResult, ErrorCode};
use crate::state::Session;

#[derive(Debug, Default, Serialize, Type)]
pub struct VaultsJoined {
    /// Now in this account, in the order found or asked.
    pub joined: Vec<VaultSummary>,
    /// Already in this account; left as they are.
    pub present: u32,
    /// Other accounts' vaults not shared with this one (a folder several people use).
    pub foreign: u32,
    /// Could not be joined; nothing of them stays on this device.
    pub failed: Vec<SyncVaultError>,
}

impl VaultsJoined {
    /// Nothing joined and something failed: that failure is the error.
    pub(crate) fn or_error(self) -> CommandResult<Self> {
        match self.failed.first() {
            Some(f) if self.joined.is_empty() => Err(f.error.clone()),
            _ => Ok(self),
        }
    }
}

/// Every vault in `folder` (or the one vault directory picked) that this account may open.
pub(crate) fn join_folder(s: &Session, folder: &Path) -> CommandResult<VaultsJoined> {
    let vaults = rs_pass_vault::folder_vaults(folder)?;
    let ids: Vec<VaultId> = vaults.iter().map(|(id, _)| *id).collect();
    // A folder several people use also holds vaults of theirs: not an error.
    join_each(s, &ids, ids.len() > 1, |id, account, kek, path| {
        let dir = vaults.iter().find(|(v, _)| *v == id).map(|(_, d)| d);
        account.join_shared(kek, dir.ok_or(rs_pass_vault::Error::FolderVaults(0))?, path)
    })
}

/// `vault_ids` from the sync server at `server`.
pub(crate) fn join_server(
    s: &Session,
    server: &str,
    vault_ids: &[VaultId],
) -> CommandResult<VaultsJoined> {
    join_each(s, vault_ids, false, |id, account, kek, path| {
        account.join_shared_server(kek, server, id, path)
    })
}

/// Vault ids typed or pasted, each once; [`ErrorCode::InvalidInput`] on anything else.
pub(crate) fn parse_ids(ids: &[String]) -> CommandResult<Vec<VaultId>> {
    let mut out: Vec<VaultId> = Vec::new();
    for text in ids.iter().map(|t| t.trim()).filter(|t| !t.is_empty()) {
        let id = text.parse().map_err(|_| ErrorCode::InvalidInput)?;
        if !out.contains(&id) {
            out.push(id);
        }
    }
    if out.is_empty() {
        return Err(ErrorCode::InvalidInput.into());
    }
    Ok(out)
}

/// Joins each vault on its own (the account is locked per vault, not for the whole run).
/// `skip_foreign`: count [`ErrorCode::NotMember`] in `foreign`, not as a failure.
fn join_each(
    s: &Session,
    ids: &[VaultId],
    skip_foreign: bool,
    open: impl Fn(VaultId, &Vault, &Kek, &Path) -> rs_pass_vault::Result<Vault>,
) -> CommandResult<VaultsJoined> {
    let mut out = VaultsJoined::default();
    for &id in ids {
        match super::join(s, id, |account, kek, path| open(id, account, kek, path)) {
            Ok(summary) => out.joined.push(summary),
            Err(e) if e.code == ErrorCode::AlreadyInitialized => out.present += 1,
            Err(e) if e.code == ErrorCode::NotMember && skip_foreign => out.foreign += 1,
            Err(e) if e.code == ErrorCode::Locked => return Err(e),
            Err(e) => out.failed.push(SyncVaultError::new(id, e.at(Step::Vault))),
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use secrecy::SecretString;

    use super::{join_folder, join_server, parse_ids};
    use crate::commands::tests::{PASSWORD, server, session};
    use crate::commands::{sync, vault, vaults};
    use crate::error::{CommandResult, ErrorCode};
    use crate::item_view::parse_vault_id;

    #[test]
    fn new_device_joins_every_vault_of_a_shared_folder() -> CommandResult<()> {
        let dir = tempfile::tempdir().expect("tempdir");
        let shared = dir.path().join("shared");
        std::fs::create_dir(&shared).expect("shared dir");
        let password = SecretString::from(PASSWORD);
        let (a_dir, b_dir, c_dir) = (
            tempfile::tempdir().expect("a"),
            tempfile::tempdir().expect("b"),
            tempfile::tempdir().expect("c"),
        );
        let a = session(&a_dir);
        let kit = vault::create(&a, &password)?.emergency_kit;
        let work = parse_vault_id(&vaults::add(&a, "Work")?.id)?;
        let family = parse_vault_id(&vaults::add(&a, "Family")?.id)?;
        let stranger = session(&c_dir);
        vault::create(&stranger, &password)?;
        for (s, id) in [
            (&a, crate::commands::tests::personal(&a)),
            (&a, work),
            (&a, family),
            (&stranger, crate::commands::tests::personal(&stranger)),
        ] {
            s.with_vault_id(id, |v| Ok(v.sync_attach(&shared)?))?;
            sync::sync_once(s, id)?;
        }

        let b = session(&b_dir);
        *b.sync.join_folder.lock().expect("lock") = Some(shared.clone());
        let rest = sync::join(&b, &password, &SecretString::from(kit.secret_key))?;
        assert_eq!((rest.joined.len(), rest.present, rest.foreign), (2, 1, 1));
        assert_eq!(rest.failed, []);
        assert_eq!(b.with_account(|acc| Ok(acc.vaults().len()))?, 3);

        // Again from Settings: nothing new.
        let again = join_folder(&b, &shared)?;
        assert_eq!(
            (again.joined.len(), again.present, again.foreign),
            (0, 3, 1)
        );
        // One vault's directory of another account: an error, not a silent skip.
        let theirs = shared.join(crate::commands::tests::personal(&stranger).to_string());
        let refused = join_folder(&b, &theirs)?.or_error().unwrap_err();
        assert_eq!(refused.code, ErrorCode::NotMember);
        assert_eq!(
            refused.diagnostic.as_deref(),
            Some("DESK-VAULT-VAULT-NOTMEMBER")
        );
        Ok(())
    }

    #[test]
    fn several_vault_ids_join_from_a_server() -> CommandResult<()> {
        let dir = tempfile::tempdir().expect("tempdir");
        let srv = server(&dir);
        let password = SecretString::from(PASSWORD);
        let (a_dir, b_dir) = (
            tempfile::tempdir().expect("a"),
            tempfile::tempdir().expect("b"),
        );
        let a = session(&a_dir);
        let kit = vault::create(&a, &password)?.emergency_kit;
        let personal = crate::commands::tests::personal(&a);
        let mut ids = vec![personal.to_string()];
        for name in ["Work", "Family"] {
            ids.push(vaults::add(&a, name)?.id);
        }
        for id in &ids {
            let id = parse_vault_id(id)?;
            a.with_vault_id(id, |v| Ok(v.sync_attach_server(&srv.url, None)?))?;
            sync::sync_once(&a, id)?;
        }
        let b = session(&b_dir);
        let key = SecretString::from(kit.secret_key);
        sync::join_server(&b, &srv.url, &ids[0], &password, &key)?;

        let unknown = rs_pass_model::VaultId::new_random().to_string();
        let typed = [
            ids[1].clone(),
            format!(" {} ", ids[2]),
            ids[1].clone(),
            ids[0].clone(),
            unknown.clone(),
        ];
        let parsed = parse_ids(&typed)?;
        assert_eq!(parsed.len(), 4, "trimmed, each once");
        assert_eq!(
            parse_ids(&["not an id".into()]).unwrap_err().code,
            ErrorCode::InvalidInput
        );
        let joined = join_server(&b, &srv.url, &parsed)?;
        let got: Vec<_> = joined.joined.iter().map(|v| v.id.clone()).collect();
        assert_eq!(got, [ids[1].clone(), ids[2].clone()]);
        assert_eq!(joined.present, 1);
        assert_eq!(
            joined.failed[0].error.diagnostic.as_deref(),
            Some("DESK-VAULT-VAULT-FOLDERVAULTS")
        );
        assert_eq!(
            joined
                .failed
                .iter()
                .map(|f| f.vault.clone())
                .collect::<Vec<_>>(),
            [unknown]
        );
        Ok(())
    }
}
