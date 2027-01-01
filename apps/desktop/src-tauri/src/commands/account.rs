//! Account keys (`docs/product/desktop.md` § Account): rekey with a new Secret Key, and join
//! again after another device rekeyed (`docs/tech/sharing.md` § Rekey).

use std::path::{Path, PathBuf};

use rs_pass_crypto::SecretKey;
use rs_pass_diagnostics::Step;
use rs_pass_model::VaultId;
use rs_pass_vault::{Vault, vault_path_in};
use secrecy::{ExposeSecret, SecretString};
use serde::Serialize;
use specta::Type;
use tauri::AppHandle;

use super::blocking;
use super::vault::{EmergencyKit, open_account, remember_key};
use crate::error::{CommandError, CommandResult, ErrorCode, command, internal};
use crate::item_view::iso;
use crate::state::Session;

mod change;
mod rescue;

#[cfg(test)]
mod recovery_tests;

pub use change::AccountRekeyed;
#[cfg(test)]
pub(crate) use change::rekey;
use change::{Pending, apply, propose};

static PROPOSAL: Pending = Pending::new(None);

/// Check the account and return the proposed kit. Nothing has been announced yet.
#[tauri::command]
#[specta::specta]
pub async fn account_rekey_prepare(
    app: AppHandle,
    password: String,
) -> CommandResult<EmergencyKit> {
    command(Step::Account, async {
        let password = SecretString::from(password);
        blocking(app, move |s| propose(s, &password, &PROPOSAL)).await
    })
    .await
}

/// Confirm with the saved key, or resume a partial change with both kits.
#[tauri::command]
#[specta::specta]
pub async fn account_rekey(
    app: AppHandle,
    password: String,
    secret_key: String,
    old_key: Option<String>,
) -> CommandResult<AccountRekeyed> {
    command(Step::Account, async {
        let password = SecretString::from(password);
        let saved = SecretString::from(secret_key);
        let original = old_key.map(SecretString::from);
        blocking(app.clone(), move |s| {
            apply(
                s,
                &password,
                &saved,
                original.as_ref(),
                &PROPOSAL,
                |generation| {
                    crate::sync::after_rekey(&app, generation);
                },
            )
        })
        .await
    })
    .await
}

/// Rejoin from a folder or server after a key change. Copy local histories to new vaults
/// and keep the originals as `*.pre-rekey`. Direct-only files stay in place for pairing.
#[tauri::command]
#[specta::specta]
pub async fn account_rejoin(
    app: AppHandle,
    password: String,
    secret_key: String,
) -> CommandResult<RejoinResult> {
    command(Step::Account, async {
        let password = SecretString::from(password);
        let secret_key = SecretString::from(secret_key);
        let result = blocking(app.clone(), move |s| rejoin(s, &password, &secret_key)).await?;
        crate::sync::after_unlock(&app);
        Ok(result)
    })
    .await
}

/// The Emergency Kit again (Settings → Account), after master password re-entry: the Secret
/// Key this device stores. [`ErrorCode::SecretKeyRequired`] if it stores none.
#[tauri::command]
#[specta::specta]
pub async fn account_emergency_kit(
    app: AppHandle,
    password: String,
) -> CommandResult<EmergencyKit> {
    command(Step::Account, async {
        let password = SecretString::from(password);
        blocking(app, move |s| emergency_kit(s, &password)).await
    })
    .await
}

pub(crate) fn emergency_kit(s: &Session, password: &SecretString) -> CommandResult<EmergencyKit> {
    s.verify_password(password)?;
    let id = Vault::peek_id(&s.vault_path)?;
    let key = s.key_store.load(id)?.ok_or(ErrorCode::SecretKeyRequired)?;
    Ok(EmergencyKit {
        account_id: id.to_string(),
        secret_key: key.to_text().expose_secret().to_owned(),
        created: None,
    })
}

/// Vault that did not join again; its old file is kept as `*.pre-rekey`.
#[derive(Debug, Serialize, Type)]
pub struct RejoinPending {
    pub name: String,
    pub vault_id: String,
    /// Folder or server it syncs through, for "Join a shared vault".
    pub location: String,
    pub error: CommandError,
}

/// A local vault that could not be rescued or whose old file could not be set aside.
#[derive(Debug, Serialize, Type)]
pub struct RejoinFailure {
    pub name: String,
    pub vault_id: String,
    pub error: CommandError,
}

#[derive(Debug, Default, Serialize, Type)]
pub struct RejoinResult {
    /// Shared vaults whose owner has not synced since the rekey: join them later.
    pub waiting: Vec<RejoinPending>,
    /// Local vaults copied to the new account with all versions and trash.
    pub rescued: Vec<String>,
    pub failed: Vec<RejoinFailure>,
}

/// An old vault and where it syncs, read while the old keys still open it.
struct Old {
    vault: Vault,
    path: PathBuf,
    location: Location,
}

pub(crate) fn rejoin(
    s: &Session,
    password: &SecretString,
    secret_key: &SecretString,
) -> CommandResult<RejoinResult> {
    rs_pass_vault::travel::require_inactive(&s.data_dir)?;
    let key = SecretKey::parse(secret_key.expose_secret())?;
    let synced = s.with_vault(|v| Ok(v.sync_folder()?.is_some() || v.sync_server()?.is_some()))?;
    if !synced {
        return Err(ErrorCode::NotSynced.into());
    }
    let account = s.take_account().ok_or(ErrorCode::Locked)?;
    let mut old = Vec::new();
    for (i, vault) in account.into_vaults().into_iter().enumerate() {
        let path = if i == 0 {
            s.vault_path.clone()
        } else {
            vault_path_in(&s.data_dir, vault.id())
        };
        let location = Location::of(&vault)?;
        old.push(Old {
            vault,
            path,
            location,
        });
    }
    let mut rest = old.split_off(1);
    let personal = old.pop().ok_or(ErrorCode::NotFound)?;
    let account = match rescue::join_personal(s, personal, &mut rest, password, &key) {
        Ok(vault) => vault,
        Err(e) => {
            drop(rest);
            // Back to the old keys; the join error is what the user needs to see.
            if let Err(reopen) = super::vault::unlock(s, password, None) {
                tracing::warn!("old vault not reopened ({:?})", reopen.code);
            }
            return Err(e);
        }
    };
    let result = join_rest(s, &account, rest, password, &key);
    let personal_id = account.id();
    remember_key(s, personal_id, &key);
    super::biometric::disable(s, personal_id);
    super::biometric::password_unlocked(s, personal_id);
    open_account(s, account);
    Ok(result)
}

/// Never-synced vaults are rescued into new vaults; synced ones join again (own) or wait for
/// their owner (shared).
fn join_rest(
    s: &Session,
    account: &Vault,
    rest: Vec<Old>,
    password: &SecretString,
    key: &SecretKey,
) -> RejoinResult {
    let mut result = RejoinResult::default();
    for o in rest {
        let name = o.vault.name().unwrap_or_default();
        let id = o.vault.id();
        if matches!(o.location, Location::Direct | Location::Local) {
            result.failed.push(RejoinFailure {
                name,
                vault_id: id.to_string(),
                error: CommandError::from(ErrorCode::NotSynced).at(Step::Account),
            });
            continue;
        }
        if let Location::Rescued(target) = o.location {
            remember_key(s, target, key);
            result.rescued.push(name.clone());
            drop(o.vault);
            if let Err(e) = set_aside(&o.path) {
                result.failed.push(RejoinFailure {
                    name,
                    vault_id: id.to_string(),
                    error: e.at(Step::Account),
                });
            }
            continue;
        }
        drop(o.vault);
        if let Err(e) = set_aside(&o.path) {
            result.failed.push(RejoinFailure {
                name,
                vault_id: id.to_string(),
                error: e.at(Step::Account),
            });
            continue;
        }
        let joined = o
            .location
            .join(id, &o.path, password, key)
            .or_else(|e| match e {
                rs_pass_vault::Error::Unlock if !o.path.try_exists().unwrap_or(true) => {
                    o.location.join_shared(account, id, &o.path)
                }
                e => Err(e),
            });
        match joined {
            Ok(v) => remember_key(s, v.id(), key),
            Err(e) => result.waiting.push(RejoinPending {
                name,
                vault_id: id.to_string(),
                location: o.location.describe(),
                error: CommandError::from(e).at(Step::Account),
            }),
        }
    }
    result
}

enum Location {
    Folder(PathBuf),
    Server(String),
    Direct,
    Local,
    Rescued(VaultId),
}

impl Location {
    fn of(v: &Vault) -> CommandResult<Self> {
        Ok(match (v.sync_folder()?, v.sync_server()?) {
            (Some(f), _) => Self::Folder(f),
            (None, Some(s)) => Self::Server(s),
            (None, None) if v.syncs()? => Self::Direct,
            (None, None) => Self::Local,
        })
    }

    fn describe(&self) -> String {
        match self {
            Self::Folder(f) => super::sync::folder_display(f),
            Self::Server(s) => Vault::server_label(s),
            Self::Direct | Self::Local | Self::Rescued(_) => String::new(),
        }
    }

    /// Own vault: the join file carries the new account keys once the rekeying device synced.
    fn join(
        &self,
        id: VaultId,
        path: &Path,
        password: &SecretString,
        key: &SecretKey,
    ) -> rs_pass_vault::Result<Vault> {
        match self {
            Self::Folder(f) => Vault::join(
                &rs_pass_sync_client::FolderTransport::vault_directory(f, id)?,
                path,
                password,
                key,
            ),
            Self::Server(s) => Vault::join_server(s, id, path, password, key),
            Self::Direct | Self::Local | Self::Rescued(_) => Err(rs_pass_vault::Error::NotAttached),
        }
    }

    /// Vault shared with this account: opens once its creator synced after the rekey.
    fn join_shared(
        &self,
        account: &Vault,
        id: VaultId,
        path: &Path,
    ) -> rs_pass_vault::Result<Vault> {
        match self {
            Self::Folder(f) => account.join_shared(account.kek(), &f.join(id.to_string()), path),
            Self::Server(s) => account.join_shared_server(account.kek(), s, id, path),
            Self::Direct | Self::Local | Self::Rescued(_) => Err(rs_pass_vault::Error::NotAttached),
        }
    }
}

/// Moves `path` to `<path>.pre-rekey` (numbered if taken); nothing is deleted.
fn set_aside(path: &Path) -> CommandResult<PathBuf> {
    let mut n = 0;
    let target = loop {
        let suffix = if n == 0 {
            String::new()
        } else {
            format!(".{n}")
        };
        let mut name = path.as_os_str().to_owned();
        name.push(format!(".pre-rekey{suffix}"));
        let candidate = PathBuf::from(name);
        if !candidate.exists() {
            break candidate;
        }
        n += 1;
    };
    std::fs::rename(path, &target).map_err(|e| internal(&e))?;
    Ok(target)
}

fn stored_key(s: &Session) -> CommandResult<SecretKey> {
    let id = Vault::peek_id(&s.vault_path)?;
    Ok(s.key_store.load(id)?.ok_or(ErrorCode::SecretKeyRequired)?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::commands::tests::{PASSWORD, session};

    #[test]
    fn rejoin_pending_omits_the_private_server_route() {
        let location = Location::Server("https://sync.example/private-marker".into());
        assert_eq!(location.describe(), "https://sync.example/…");
    }

    #[cfg(unix)]
    #[test]
    fn rejoin_preserves_the_backup_and_sync_error_when_first_sync_fails() -> CommandResult<()> {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().expect("tempdir");
        let old_dir = tempfile::tempdir().expect("old vaults");
        let s = session(&dir);
        let password = SecretString::from(PASSWORD);
        super::super::vault::create(&s, &password)?;
        let key = stored_key(&s)?;
        s.with_vault(|account| {
            let mut old = account.create_vault(account.kek(), old_dir.path(), "Work")?;
            let id = old.id();
            let path = vault_path_in(old_dir.path(), id);
            let folder = dir.path().join("shared");
            std::fs::create_dir(&folder).expect("folder");
            old.sync_attach(&folder)?;
            old.sync_now()?;
            let devices = folder.join(id.to_string()).join("devices");
            std::fs::set_permissions(&devices, std::fs::Permissions::from_mode(0o500))
                .expect("read only");
            let result = join_rest(
                &s,
                account,
                vec![Old {
                    vault: old,
                    path: path.clone(),
                    location: Location::Folder(folder),
                }],
                &password,
                &key,
            );
            std::fs::set_permissions(devices, std::fs::Permissions::from_mode(0o700))
                .expect("restore permissions");
            assert!(!path.exists(), "failed join leaves no partial vault");
            let backup = path.with_extension("rspass.pre-rekey");
            assert_eq!(Vault::unlock(&backup, &password, &key)?.id(), id);
            assert_eq!(result.waiting.len(), 1);
            let failed = &result.waiting[0].error;
            assert_ne!(failed.code, ErrorCode::AlreadyInitialized);
            assert_eq!(failed.diagnostic.as_deref(), Some("DESK-ACCOUNT-IO-DENIED"));
            Ok(())
        })
    }

    #[test]
    fn partial_rekey_returns_the_work_kit_when_personal_fails() -> CommandResult<()> {
        use crate::commands::{items, tests};
        let dir = tempfile::tempdir().expect("tempdir");
        let s = session(&dir);
        let password = SecretString::from(PASSWORD);
        super::super::vault::create(&s, &password)?;
        let old = stored_key(&s)?;
        let personal = tests::personal(&s);
        let work = super::super::vaults::add(&s, "Work")?.id;
        let id = crate::item_view::parse_vault_id(&work)?;
        items::create(&s, &tests::login(None))?;
        items::create_in(&s, &tests::login(None), Some(&work))?;
        let folder = dir.path().join("shared");
        std::fs::create_dir(&folder).expect("folder");
        s.with_vault(|v| Ok(v.sync_attach(&folder)?))?;
        std::fs::write(
            folder.join(personal.to_string()).join("vault.join"),
            b"\xff",
        )
        .expect("corrupt join");

        // A refusing Work keystore must not hide the saved kit or replace Personal's key.
        let blocked = dir.path().join("keys").join(format!("{work}.secret-key"));
        std::fs::create_dir(&blocked).expect("refuse key write");
        let changed = rekey(&s, &password)?;
        assert_eq!(changed.not_rekeyed.len(), 1);
        assert_eq!(changed.not_rekeyed[0].vault_id, personal.to_string());
        assert_eq!(changed.switched.len(), 1);
        assert_eq!(changed.switched[0].vault_id, work);
        assert!(changed.switched[0].key_store_error.is_some());
        assert!(changed.reopen_error.is_none());
        assert_eq!(tests::personal(&s), personal);
        Vault::unlock(&s.vault_path, &password, &stored_key(&s)?)?;
        let new_key = SecretKey::parse(&changed.kit.secret_key)?;
        s.lock();
        let work_path = vault_path_in(&s.data_dir, id);
        let work = Vault::unlock(&work_path, &password, &new_key)?;
        assert_eq!(work.list(rs_pass_vault::Scope::All)?.len(), 1);
        let first = Vault::unlock(&s.vault_path, &password, &old)?;
        assert_eq!(first.list(rs_pass_vault::Scope::All)?.len(), 1);
        Ok(())
    }

    #[test]
    fn partial_rekey_preserves_the_failed_vaults_cause() -> CommandResult<()> {
        let dir = tempfile::tempdir().expect("tempdir");
        let s = session(&dir);
        let password = SecretString::from(PASSWORD);
        super::super::vault::create(&s, &password)?;
        let work = super::super::vaults::add(&s, "Work")?.id;
        let id = crate::item_view::parse_vault_id(&work)?;
        let folder = dir.path().join("shared");
        std::fs::create_dir(&folder).expect("folder");
        s.with_vault_id(id, |v| Ok(v.sync_attach(&folder)?))?;
        std::fs::write(folder.join(&work).join("vault.join"), b"\xff").expect("corrupt join");

        let changed = rekey(&s, &password)?;
        assert_eq!(changed.not_rekeyed.len(), 1);
        let failed = &changed.not_rekeyed[0];
        assert_eq!(failed.vault_id, work);
        assert_eq!(failed.name.as_deref(), Some("Work"));
        assert_eq!(
            failed.error.diagnostic.as_deref(),
            Some("DESK-ACCOUNT-PROTO-FORMAT")
        );
        let json = serde_json::to_value(failed).expect("failure JSON");
        assert!(json["error"].get("cause").is_none());
        Ok(())
    }

    #[test]
    fn rejoin_reports_unavailable_vaults_and_keeps_a_local_vault_if_rescue_fails()
    -> CommandResult<()> {
        let dir = tempfile::tempdir().expect("tempdir");
        let old_dir = tempfile::tempdir().expect("old vaults");
        let s = session(&dir);
        let password = SecretString::from(PASSWORD);
        super::super::vault::create(&s, &password)?;
        let key = stored_key(&s)?;
        s.with_vault(|account| {
            let synced = account.create_vault(account.kek(), old_dir.path(), "Work")?;
            let id = synced.id();
            let path = vault_path_in(old_dir.path(), id);
            let old = Old {
                vault: synced,
                path: path.clone(),
                location: Location::Folder(dir.path().join("unavailable")),
            };
            let result = join_rest(&s, account, vec![old], &password, &key);
            assert_eq!(result.waiting.len(), 1);
            let failed = &result.waiting[0];
            assert_eq!(failed.vault_id, id.to_string());
            assert!(
                failed
                    .error
                    .diagnostic
                    .as_deref()
                    .is_some_and(|c| c.starts_with("DESK-ACCOUNT-"))
            );
            assert!(path.with_extension("rspass.pre-rekey").exists());

            let local = account.create_vault(account.kek(), old_dir.path(), "Local")?;
            let path = vault_path_in(old_dir.path(), local.id());
            // The destination cannot hold rescued vaults; the source must stay where it was.
            std::fs::write(s.data_dir.join("vaults"), b"blocked").expect("block destination");
            let mut rest = [Old {
                vault: local,
                path: path.clone(),
                location: Location::Local,
            }];
            let stage = tempfile::tempdir_in(&s.data_dir).expect("stage");
            let err =
                rescue::stage_locals(&s, account, &mut rest, stage.path()).expect_err("blocked");
            assert!(err.at(Step::Account).diagnostic.is_some());
            assert!(path.exists(), "failed rescue must keep the original file");
            assert!(!path.with_extension("rspass.pre-rekey").exists());
            Ok(())
        })
    }

    #[test]
    fn emergency_kit_again_needs_the_master_password() -> CommandResult<()> {
        let dir = tempfile::tempdir().expect("tempdir");
        let s = session(&dir);
        let created = super::super::vault::create(&s, &SecretString::from(PASSWORD))?;
        let wrong = emergency_kit(&s, &SecretString::from("not the password"));
        assert_eq!(wrong.err().map(|e| e.code), Some(ErrorCode::WrongPassword));
        let kit = emergency_kit(&s, &SecretString::from(PASSWORD))?;
        assert_eq!(kit.secret_key, created.emergency_kit.secret_key);
        assert_eq!(kit.account_id, created.emergency_kit.account_id);
        assert!(kit.created.is_none());
        Ok(())
    }
}
