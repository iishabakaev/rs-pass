//! Set up sync for one or several vaults through one transport (`docs/product/sync.md`
//! § Several vaults).

use rs_pass_diagnostics::Step;
use rs_pass_model::VaultId;
use secrecy::SecretString;
use serde::{Deserialize, Serialize};
use specta::Type;
use tauri::{AppHandle, Manager};

use super::all::SyncVaultError;
use super::pick_folder;
use crate::commands::blocking;
use crate::error::{CommandError, CommandResult, ErrorCode, command};
use crate::item_view::parse_vault_id;
use crate::state::Session;

/// Where the vaults sync. The folder is picked in a native dialog, never sent by the UI.
#[derive(Deserialize, Type)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum SyncTransport {
    Folder,
    /// rs-pass's folder in iCloud Drive (macOS, iOS): a folder transport.
    Icloud,
    /// `registration_token` only for servers that require one for a new vault.
    Server {
        url: String,
        registration_token: Option<String>,
    },
    /// `relay`: `null` (none), `"n0"` (public n0 relays) or an `https://` self-hosted relay URL.
    P2p {
        relay: Option<String>,
        mdns: bool,
    },
}

impl std::fmt::Debug for SyncTransport {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Folder => f.write_str("Folder"),
            Self::Icloud => f.write_str("Icloud"),
            Self::Server { .. } => f.write_str("Server(..)"),
            Self::P2p { relay, mdns } => f
                .debug_struct("P2p")
                .field("relay", relay)
                .field("mdns", mdns)
                .finish(),
        }
    }
}

#[derive(Debug, Default, Serialize, Type)]
pub struct SyncAttachResult {
    /// Vaults set up, in the order asked.
    pub attached: Vec<String>,
    /// Vaults after the first success that could not be set up.
    pub failed: Vec<SyncVaultError>,
}

/// The transport the vault code takes.
enum Target {
    Folder(std::path::PathBuf),
    /// Resolved off the async runtime ([`super::icloud_folder`]).
    Icloud,
    Server(String, Option<SecretString>),
    P2p(Option<String>, bool),
}

/// Attaches every vault in `vaults` to `transport`, then watches folders and syncs. `null`
/// if the folder picker was cancelled. The first vault's error is returned as is (nothing
/// attached); later failures are listed per vault and the others stay attached.
#[tauri::command]
#[specta::specta]
pub async fn sync_attach(
    app: AppHandle,
    vaults: Vec<String>,
    transport: SyncTransport,
) -> CommandResult<Option<SyncAttachResult>> {
    command(Step::Sync, async {
        let vaults = vaults
            .iter()
            .map(|v| parse_vault_id(v))
            .collect::<CommandResult<Vec<_>>>()?;
        let generation = app.state::<Session>().generation();
        let target = match transport {
            SyncTransport::Folder => match pick_folder(&app).await? {
                Some(folder) => Target::Folder(folder),
                None => return Ok(None),
            },
            SyncTransport::Server {
                url,
                registration_token,
            } => Target::Server(
                url.trim().to_owned(),
                registration_token
                    .filter(|t| !t.trim().is_empty())
                    .map(SecretString::from),
            ),
            SyncTransport::Icloud => Target::Icloud,
            SyncTransport::P2p { relay, mdns } => Target::P2p(relay, mdns),
        };
        let handle = app.clone();
        let result = blocking(app, move |s| {
            super::check_picker_generation(s, generation)?;
            let target = match target {
                Target::Icloud => Target::Folder(super::icloud_folder()?),
                other => other,
            };
            attach_all(s, &vaults, &target)
        })
        .await?;
        crate::sync::after_unlock(&handle);
        Ok(Some(result))
    })
    .await
}

fn attach_all(s: &Session, vaults: &[VaultId], target: &Target) -> CommandResult<SyncAttachResult> {
    let mut result = SyncAttachResult::default();
    for &vault in vaults {
        match attach_one(s, vault, target) {
            Ok(()) => result.attached.push(vault.to_string()),
            Err(e) if result.attached.is_empty() => return Err(e),
            Err(e) => result
                .failed
                .push(SyncVaultError::new(vault, e.at(Step::Sync))),
        }
    }
    Ok(result)
}

fn attach_one(s: &Session, vault: VaultId, target: &Target) -> Result<(), CommandError> {
    match target {
        Target::Folder(folder) => s.with_vault_id(vault, |v| Ok(v.sync_attach(folder)?)),
        Target::Server(url, token) => {
            s.with_vault_id(vault, |v| Ok(v.sync_attach_server(url, token.clone())?))
        }
        Target::P2p(relay, mdns) => super::p2p::attach(s, vault, relay.clone(), *mdns),
        // Resolved to a folder in `sync_attach`.
        Target::Icloud => Err(ErrorCode::Internal.into()),
    }
}

#[cfg(test)]
mod tests {
    use secrecy::SecretString;

    use super::{Target, attach_all};
    use crate::commands::sync::{all, status};
    use crate::commands::tests::{PASSWORD, personal, session};
    use crate::commands::{vault, vaults};
    use crate::error::{CommandResult, ErrorCode};

    #[test]
    fn server_debug_and_status_hide_private_routes() -> CommandResult<()> {
        let dir = tempfile::tempdir().expect("tempdir");
        let s = session(&dir);
        vault::create(&s, &SecretString::from(PASSWORD))?;
        let upstream = crate::commands::tests::server(&dir);
        // A normalized path still exercises status on the original configured string.
        let url = format!("{}/private-marker/..", upstream.url);
        let request = super::SyncTransport::Server {
            url: url.clone(),
            registration_token: Some("private-token".into()),
        };
        assert!(!format!("{request:?}").contains("private-"));
        let id = personal(&s);
        attach_all(&s, &[id], &Target::Server(url, None))?;
        let view = status(&s, id)?;
        assert!(!format!("{view:?}").contains("private-marker"));
        assert!(
            !serde_json::to_string(&view)
                .unwrap()
                .contains("private-marker")
        );
        Ok(())
    }

    #[test]
    fn several_vaults_attach_to_one_folder_in_own_subfolders() -> CommandResult<()> {
        let dir = tempfile::tempdir().expect("tempdir");
        let s = session(&dir);
        vault::create(&s, &SecretString::from(PASSWORD))?;
        let work = vaults::add(&s, "Work")?;
        let work = crate::item_view::parse_vault_id(&work.id)?;
        let me = personal(&s);
        let folder = dir.path().join("shared");
        std::fs::create_dir_all(&folder).expect("folder");

        let done = attach_all(&s, &[me, work], &Target::Folder(folder.clone()))?;
        assert_eq!(done.attached, [me.to_string(), work.to_string()]);
        assert_eq!(done.failed, []);
        for id in [me, work] {
            assert!(folder.join(id.to_string()).join("vault.join").is_file());
            assert!(status(&s, id)?.folder.is_some());
        }
        let synced = all::SyncAllResult::collect(&all::sync_all(&s)?);
        assert_eq!((synced.attached, synced.errors.len()), (2, 0));

        // Already attached: the first failure is the command's error, nothing changes.
        let again = attach_all(&s, &[me], &Target::Folder(dir.path().join("other")));
        assert_eq!(again.unwrap_err().code, ErrorCode::AlreadyAttached);
        Ok(())
    }

    #[test]
    fn later_failures_are_listed_per_vault() -> CommandResult<()> {
        let dir = tempfile::tempdir().expect("tempdir");
        let s = session(&dir);
        vault::create(&s, &SecretString::from(PASSWORD))?;
        let work = vaults::add(&s, "Work")?;
        let work = crate::item_view::parse_vault_id(&work.id)?;
        let me = personal(&s);
        let first = dir.path().join("first");
        let second = dir.path().join("second");
        std::fs::create_dir_all(&first).expect("folder");
        std::fs::create_dir_all(&second).expect("folder");
        attach_all(&s, &[work], &Target::Folder(first))?;

        let done = attach_all(&s, &[me, work], &Target::Folder(second))?;
        assert_eq!(done.attached, [me.to_string()]);
        assert_eq!(done.failed.len(), 1);
        let failed = &done.failed[0];
        assert_eq!(failed.vault, work.to_string());
        assert_eq!(failed.error.code, ErrorCode::AlreadyAttached);
        assert_eq!(
            failed.error.diagnostic.as_deref(),
            Some("DESK-SYNC-VAULT-ATTACHED")
        );
        Ok(())
    }
}
